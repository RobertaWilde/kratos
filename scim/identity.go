// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gofrs/uuid"

	"github.com/ory/kratos/identity"
	"github.com/ory/x/sqlxx"
)

// DefaultIdentitySchemaID is used when an IdentityApplier is not configured
// with a traits schema. Operators should set the schema that matches the
// SCIM traits mapping.
const DefaultIdentitySchemaID = "default"

// ApplyRequest is passed to an EntryApplier for one scheduled entry.
type ApplyRequest struct {
	Tenant *Tenant
	Entry  *Entry
}

// ApplyResult is the outcome of applying one entry to the identity model.
type ApplyResult struct {
	// IdentityID is the Kratos identity created or linked.
	IdentityID uuid.UUID
	// Duplicate is true when the applier detected an existing identity for the
	// same tenant-scoped key and linked it instead of creating a new one.
	Duplicate bool
}

// EntryApplier applies a single sync entry to the target identity model.
// Implementations must be safe for sequential use per batch; the coordinator
// calls them one entry at a time in Seq order.
type EntryApplier interface {
	Apply(ctx context.Context, req ApplyRequest) (ApplyResult, error)
}

// IdentityWriter is the subset of the Kratos identity persistence/manager
// surface required to create identities. *identity.Pool /
// persistence.Persister and identity.Manager all satisfy this shape.
type IdentityWriter interface {
	CreateIdentity(ctx context.Context, id *identity.Identity) error
}

// IdentityApplier bridges sync entries to the existing Kratos identity model.
//
// The tenant-scoped DedupKey is stored on identity.ExternalID, which is the
// native external-link field of identity.Identity and is unique per network,
// giving idempotent redelivery semantics at the identity layer as well.
type IdentityApplier struct {
	Writer   IdentityWriter
	SchemaID string
}

// NewIdentityApplier creates an IdentityApplier. Empty schemaID defaults to
// DefaultIdentitySchemaID.
func NewIdentityApplier(writer IdentityWriter, schemaID string) *IdentityApplier {
	if strings.TrimSpace(schemaID) == "" {
		schemaID = DefaultIdentitySchemaID
	}
	return &IdentityApplier{Writer: writer, SchemaID: schemaID}
}

// Apply maps the entry to a *identity.Identity and persists it through the
// configured IdentityWriter.
func (a *IdentityApplier) Apply(ctx context.Context, req ApplyRequest) (ApplyResult, error) {
	if a == nil || a.Writer == nil {
		return ApplyResult{}, NewSyncError(FailureInternal, "identity_writer_missing", fmt.Errorf("identity writer is not configured"))
	}
	if req.Entry == nil {
		return ApplyResult{}, NewSyncError(FailureInvalidEntry, "empty_request", ErrInvalidEntry)
	}

	traits, err := TraitsFromEntry(req.Entry)
	if err != nil {
		return ApplyResult{}, NewSyncError(FailureInvalidEntry, "invalid_traits", fmt.Errorf("%w: %v", ErrInvalidEntry, err))
	}

	ident := identity.NewIdentity(a.SchemaID)
	ident.ID = uuid.Must(uuid.NewV4())
	ident.ExternalID = sqlxx.NullString(req.Entry.DedupKey)
	ident.Traits = identity.Traits(traits)
	ident.State = identity.StateActive

	if err := a.Writer.CreateIdentity(ctx, ident); err != nil {
		return ApplyResult{}, Classify(err)
	}
	return ApplyResult{IdentityID: ident.ID}, nil
}

// TraitsFromEntry extracts Kratos traits from a sync entry payload.
//
// It accepts either a raw traits document or a SCIM resource envelope that
// carries a nested "traits" object. A plain SCIM User/Group JSON document is
// used as traits verbatim so the configured identity schema can declare the
// SCIM-mapped attributes.
func TraitsFromEntry(entry *Entry) (json.RawMessage, error) {
	if entry == nil {
		return nil, fmt.Errorf("nil entry")
	}
	payload := entry.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return nil, err
	}
	if raw, ok := envelope["traits"]; ok {
		var traits json.RawMessage
		if err := json.Unmarshal(raw, &traits); err != nil {
			return nil, fmt.Errorf("traits is not a JSON object: %w", err)
		}
		if len(traits) == 0 || string(traits) == "null" {
			return json.RawMessage(`{}`), nil
		}
		return traits, nil
	}
	return payload, nil
}

// Group is a tenant-scoped group referenced by sync entries. It mirrors the
// group concept of the SCIM identity model while carrying explicit tenant
// ownership for cross-tenant reference enforcement.
type Group struct {
	ID       string
	TenantID uuid.UUID
	Name     string
}

// GroupDirectory resolves groups by id. ErrNotFound (wrapping ErrGroupNotFound
// or ErrNotFound) means the group does not exist.
type GroupDirectory interface {
	GetGroup(ctx context.Context, id string) (*Group, error)
}

// MemoryGroupDirectory is an in-memory tenant-scoped group registry used by
// tests and standalone deployments.
type MemoryGroupDirectory struct {
	groups map[string]*Group
}

// NewMemoryGroupDirectory creates an empty group directory.
func NewMemoryGroupDirectory() *MemoryGroupDirectory {
	return &MemoryGroupDirectory{groups: make(map[string]*Group)}
}

// Put inserts or replaces a group.
func (d *MemoryGroupDirectory) Put(group *Group) {
	if d == nil || group == nil || group.ID == "" {
		return
	}
	d.groups[group.ID] = group
}

// GetGroup implements GroupDirectory.
func (d *MemoryGroupDirectory) GetGroup(_ context.Context, id string) (*Group, error) {
	group, ok := d.groups[id]
	if !ok {
		return nil, fmt.Errorf("%w: group %q", ErrGroupNotFound, id)
	}
	copy := *group
	return &copy, nil
}

// ReferenceChecker validates cross-resource references of an entry before the
// applier runs.
type ReferenceChecker interface {
	CheckReferences(ctx context.Context, tenant *Tenant, entry *Entry) error
}

// GroupReferenceChecker enforces that every group referenced by an entry is
// owned by the entry's tenant.
type GroupReferenceChecker struct {
	Directory GroupDirectory
}

// CheckReferences implements ReferenceChecker.
func (c *GroupReferenceChecker) CheckReferences(ctx context.Context, tenant *Tenant, entry *Entry) error {
	if c == nil || c.Directory == nil {
		return nil
	}
	if tenant == nil || entry == nil {
		return NewSyncError(FailureInvalidEntry, "empty_reference_check", ErrInvalidEntry)
	}
	refs := entry.GroupRefs
	if len(refs) == 0 {
		refs = ExtractSCIMGroupRefs(entry.Payload)
	}
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		group, err := c.Directory.GetGroup(ctx, ref)
		if err != nil {
			if IsNotFound(err) {
				return NewSyncError(FailureGroupNotFound, "group_not_found",
					fmt.Errorf("%w: %q", ErrGroupNotFound, ref))
			}
			return err
		}
		if group.TenantID != tenant.ID {
			return NewSyncError(FailureGroupCrossTenant, "group_cross_tenant",
				fmt.Errorf("%w: group %q is owned by tenant %s but entry belongs to tenant %s",
					ErrGroupCrossTenant, ref, group.TenantID, tenant.ID))
		}
	}
	return nil
}

// ExtractSCIMGroupRefs extracts group identifiers from common SCIM payload
// shapes:
//
//	{"groups":[{"value":"g1"},{"$ref":"/Groups/g2"}]}
//	{"groups":["g1","g2"]}
//	{"groupRefs":["g1"]} / {"group_ids":["g1"]}
func ExtractSCIMGroupRefs(payload json.RawMessage) []string {
	if len(payload) == 0 {
		return nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil
	}
	var refs []string
	seen := make(map[string]struct{})
	add := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return
		}
		// Accept a full SCIM $ref URL such as "/Groups/g-other".
		if idx := strings.LastIndex(ref, "/"); idx >= 0 && idx < len(ref)-1 {
			candidate := strings.TrimSpace(ref[idx+1:])
			if candidate != "" {
				ref = candidate
			}
		}
		if _, ok := seen[ref]; ok {
			return
		}
		seen[ref] = struct{}{}
		refs = append(refs, ref)
	}

	for _, key := range []string{"groups", "groupRefs", "group_ids", "groupIds"} {
		raw, ok := doc[key]
		if !ok {
			continue
		}
		var strings []string
		if err := json.Unmarshal(raw, &strings); err == nil {
			for _, s := range strings {
				add(s)
			}
			continue
		}
		var objects []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &objects); err == nil {
			for _, obj := range objects {
				for _, field := range []string{"value", "id", "$ref", "ref"} {
					if v, ok := obj[field]; ok {
						var s string
						if json.Unmarshal(v, &s) == nil {
							add(s)
						}
					}
				}
			}
		}
	}
	return refs
}
