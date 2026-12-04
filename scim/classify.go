// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/ory/herodot"
)

// FailureCategory is the stable, machine-readable classification of a failed
// entry. Categories drive retry decisions and operator triage.
type FailureCategory string

const (
	// FailureTenantNotFound: the batch addressed a tenant that is not registered.
	FailureTenantNotFound FailureCategory = "tenant_not_found"
	// FailureTenantDisabled: the tenant exists but is suspended.
	FailureTenantDisabled FailureCategory = "tenant_disabled"
	// FailureInvalidEntry: the payload is malformed or fails entry validation.
	FailureInvalidEntry FailureCategory = "invalid_entry"
	// FailureGroupCrossTenant: an entry references a group owned by another tenant.
	FailureGroupCrossTenant FailureCategory = "group_cross_tenant"
	// FailureGroupNotFound: a referenced group does not exist yet (may be
	// synced later, so this category is retryable).
	FailureGroupNotFound FailureCategory = "group_not_found"
	// FailureIdentityConflict: the target identity already exists with a
	// conflicting external id or unique attribute.
	FailureIdentityConflict FailureCategory = "identity_conflict"
	// FailureTransient: a temporary downstream/storage failure.
	FailureTransient FailureCategory = "transient"
	// FailureApplierError: the identity applier returned an unclassified error.
	FailureApplierError FailureCategory = "applier_error"
	// FailureInternal: a panic or an unexpected invariant violation.
	FailureInternal FailureCategory = "internal"
)

// Retryable reports whether the category is eligible for automatic retry
// without operator intervention.
func (c FailureCategory) Retryable() bool {
	switch c {
	case FailureTransient, FailureGroupNotFound, FailureApplierError, FailureInternal:
		return true
	default:
		return false
	}
}

// Sentinel errors for the domain. Callers and adapters can wrap them with
// fmt.Errorf("...: %w", ErrX) and Classify will map them.
var (
	ErrNotFound          = errors.New("scim: resource not found")
	ErrDuplicate         = errors.New("scim: duplicate resource")
	ErrTenantNotFound    = errors.New("scim: tenant not found")
	ErrTenantDisabled    = errors.New("scim: tenant disabled")
	ErrInvalidEntry      = errors.New("scim: invalid sync entry")
	ErrGroupCrossTenant  = errors.New("scim: group belongs to another tenant")
	ErrGroupNotFound     = errors.New("scim: referenced group not found")
	ErrIdentityConflict  = errors.New("scim: identity conflict")
	ErrIllegalTransition = errors.New("scim: illegal entry state transition")
)

// SyncError is the classified failure attached to a failed entry or tenant.
type SyncError struct {
	Category  FailureCategory `json:"category"`
	Code      string          `json:"code,omitempty"`
	Message   string          `json:"message"`
	Retryable bool            `json:"retryable"`
	Err       error           `json:"-"`
}

// NewSyncError builds a classified error, defaulting Retryable from Category.
func NewSyncError(category FailureCategory, code string, err error) *SyncError {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return &SyncError{
		Category:  category,
		Code:      code,
		Message:   msg,
		Retryable: category.Retryable(),
		Err:       err,
	}
}

func (e *SyncError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return fmt.Sprintf("scim/%s: %s", e.Code, e.Message)
	}
	return string(e.Category) + ": " + e.Message
}

// Unwrap exposes the wrapped sentinel for errors.Is/errors.As.
func (e *SyncError) Unwrap() error { return e.Err }

// IsNotFound reports whether err is a not-found domain error.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, ErrTenantNotFound) || errors.Is(err, ErrGroupNotFound)
}

// Classify maps any error to a stable FailureCategory. A nil error returns nil.
func Classify(err error) *SyncError {
	if err == nil {
		return nil
	}
	var se *SyncError
	if errors.As(err, &se) {
		return se
	}
	switch {
	case errors.Is(err, ErrTenantNotFound):
		return NewSyncError(FailureTenantNotFound, "tenant_not_found", err)
	case errors.Is(err, ErrTenantDisabled):
		return NewSyncError(FailureTenantDisabled, "tenant_disabled", err)
	case errors.Is(err, ErrGroupCrossTenant):
		return NewSyncError(FailureGroupCrossTenant, "group_cross_tenant", err)
	case errors.Is(err, ErrGroupNotFound):
		return NewSyncError(FailureGroupNotFound, "group_not_found", err)
	case errors.Is(err, ErrInvalidEntry):
		return NewSyncError(FailureInvalidEntry, "invalid_entry", err)
	case errors.Is(err, ErrIdentityConflict):
		return NewSyncError(FailureIdentityConflict, "identity_conflict", err)
	case errors.Is(err, ErrIllegalTransition):
		return NewSyncError(FailureInternal, "illegal_transition", err)
	case isUniqueViolation(err):
		return NewSyncError(FailureIdentityConflict, "identity_unique_violation", err)
	default:
		return NewSyncError(FailureApplierError, "applier_error", err)
	}
}

// isUniqueViolation recognizes Kratos/ORY herodot conflict errors returned by
// the identity persister without importing driver-specific error packages.
func isUniqueViolation(err error) bool {
	var he *herodot.DefaultError
	if errors.As(err, &he) && he.CodeField == http.StatusConflict {
		return true
	}
	return false
}
