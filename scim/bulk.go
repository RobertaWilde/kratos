// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// SCIM Bulk request/response constants from RFC 7644.
const (
	SCIMBulkRequestSchema  = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
	SCIMBulkResponseSchema = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"

	SCIMPathUsers  = "/Users"
	SCIMPathGroups = "/Groups"
)

// BulkOperation is one Operation element of a SCIM BulkRequest.
type BulkOperation struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	BulkID string          `json:"bulkId,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// BulkRequest is the SCIM bulk envelope.
type BulkRequest struct {
	Schemas      []string        `json:"schemas"`
	FailOnErrors int             `json:"failOnErrors,omitempty"`
	Operations   []BulkOperation `json:"Operations"`
}

// DecodeBulkRequest parses a SCIM BulkRequest body into a BatchSpec. Each
// Operation becomes one independent sync EntryInput; operation-level problems
// (unknown method, unparseable data) are encoded as entries that the state
// machine classifies as invalid_entry rather than failing the whole batch.
func DecodeBulkRequest(reader io.Reader) (BatchSpec, error) {
	raw, err := io.ReadAll(reader)
	if err != nil {
		return BatchSpec{}, fmt.Errorf("scim: read bulk request: %w", err)
	}
	var request BulkRequest
	if err := json.Unmarshal(raw, &request); err != nil {
		return BatchSpec{}, fmt.Errorf("%w: invalid SCIM bulk JSON: %v", ErrInvalidEntry, err)
	}

	spec := BatchSpec{Source: SourceSCIMBulk, Entries: make([]EntryInput, 0, len(request.Operations))}
	for _, op := range request.Operations {
		resourceType := ResourceTypeFromPath(op.Path)
		key := BulkOperationKey(op, resourceType)
		payload := op.Data
		if len(payload) == 0 || string(payload) == "null" {
			// Mutating operations without a body (for example DELETE) still
			// become an entry carrying the operation intent.
			payload = mustMarshal(map[string]any{
				"scimMethod": strings.ToUpper(strings.TrimSpace(op.Method)),
				"scimPath":   op.Path,
				"bulkId":     op.BulkID,
			})
		}
		spec.Entries = append(spec.Entries, EntryInput{
			Key:          key,
			ResourceType: resourceType,
			Payload:      payload,
		})
	}
	return spec, nil
}

// ResourceTypeFromPath maps a SCIM resource path segment to the sync resource
// type. It inspects the first path segment (case-insensitive).
func ResourceTypeFromPath(path string) string {
	trimmed := strings.TrimSpace(path)
	trimmed = strings.TrimPrefix(trimmed, "/")
	segment, _, _ := strings.Cut(trimmed, "/")
	switch strings.ToLower(segment) {
	case "users", "user":
		return ResourceUser
	case "groups", "group":
		return ResourceGroup
	default:
		return ResourceUser
	}
}

// BulkOperationKey derives the stable tenant-scoped dedup key for an
// operation from its bulkId, the resource id in the path, or the data's
// externalId/id/userName.
func BulkOperationKey(op BulkOperation, resourceType string) string {
	if bulkID := strings.TrimSpace(op.BulkID); bulkID != "" {
		return resourceType + ":" + bulkID
	}
	if id := resourceIDFromPath(op.Path); id != "" {
		return resourceType + ":" + id
	}
	if len(op.Data) > 0 {
		var doc map[string]any
		if err := json.Unmarshal(op.Data, &doc); err == nil {
			for _, field := range []string{"externalId", "id", "userName", "displayName"} {
				if value, ok := doc[field].(string); ok && strings.TrimSpace(value) != "" {
					return resourceType + ":" + strings.TrimSpace(value)
				}
			}
		}
	}
	return ""
}

func resourceIDFromPath(path string) string {
	trimmed := strings.Trim(strings.TrimSpace(path), "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) >= 2 {
		return strings.TrimSpace(parts[len(parts)-1])
	}
	return ""
}

func mustMarshal(value any) json.RawMessage {
	raw, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}
