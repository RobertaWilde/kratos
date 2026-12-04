// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// TenantResolver extracts the tenant code from an HTTP request. The default
// resolver reads the "tenant" path value (Go 1.22+ ServeMux pattern
// POST /scim/tenants/{tenant}/bulk) and falls back to the
// X-SCIM-Tenant header.
type TenantResolver func(r *http.Request) (string, error)

// DefaultTenantResolver implements the path/header convention.
func DefaultTenantResolver(r *http.Request) (string, error) {
	if tenant := strings.TrimSpace(r.PathValue("tenant")); tenant != "" {
		return tenant, nil
	}
	if tenant := strings.TrimSpace(r.Header.Get("X-SCIM-Tenant")); tenant != "" {
		return tenant, nil
	}
	return "", NewSyncError(FailureInvalidEntry, "missing_tenant", ErrInvalidEntry)
}

// BulkHandler exposes the tenant-isolated sync service as an SCIM bulk
// endpoint. It decodes an RFC 7644 BulkRequest, submits the three-level
// batch and runs the state machine synchronously, returning the per-entry
// report.
type BulkHandler struct {
	Service       *Service
	ResolveTenant TenantResolver
	// ProcessAfterSubmit controls whether the batch is processed inline
	// (default true). When false the handler returns the persisted batch and
	// the caller processes it via Service.ProcessBatch (for queue workers).
	ProcessAfterSubmit bool
}

// NewBulkHandler builds a handler with the default tenant resolver and
// inline processing enabled.
func NewBulkHandler(service *Service) *BulkHandler {
	return &BulkHandler{
		Service:            service,
		ResolveTenant:      DefaultTenantResolver,
		ProcessAfterSubmit: true,
	}
}

// ServeHTTP implements http.Handler for POST bulk requests.
func (h *BulkHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeSCIMError(w, http.StatusMethodNotAllowed, NewSyncError(FailureInvalidEntry, "method_not_allowed", nil))
		return
	}
	tenantCode, err := h.ResolveTenant(r)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, Classify(err))
		return
	}

	spec, err := DecodeBulkRequest(r.Body)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, Classify(err))
		return
	}

	batch, err := h.Service.Submit(r.Context(), tenantCode, spec)
	if err != nil {
		writeSubmitError(w, err)
		return
	}

	if !h.ProcessAfterSubmit {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"batch_id":   batch.ID,
			"tenant_id":  batch.TenantID,
			"state":      batch.State,
			"total":      batch.Total,
			"duplicates": batch.DuplicateCount,
		})
		return
	}

	report, err := h.Service.ProcessBatch(r.Context(), batch.ID)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, Classify(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schemas": []string{SCIMBulkResponseSchema},
		"report":  report,
	})
}

func writeSubmitError(w http.ResponseWriter, err error) {
	var syncErr *SyncError
	if errors.As(err, &syncErr) {
		switch syncErr.Category {
		case FailureTenantNotFound:
			writeSCIMError(w, http.StatusNotFound, syncErr)
			return
		case FailureTenantDisabled:
			writeSCIMError(w, http.StatusForbidden, syncErr)
			return
		case FailureInvalidEntry:
			writeSCIMError(w, http.StatusBadRequest, syncErr)
			return
		}
	}
	writeSCIMError(w, http.StatusInternalServerError, Classify(err))
}

func writeSCIMError(w http.ResponseWriter, status int, failure *SyncError) {
	if failure == nil {
		failure = NewSyncError(FailureInternal, "internal", nil)
	}
	writeJSON(w, status, map[string]any{
		"schemas":  []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":   status,
		"scimType": string(failure.Category),
		"detail":   failure.Message,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// ContextKey is the type for request-scoped SCIM values.
type ContextKey string

// WithTenant returns a context carrying the tenant code (useful for custom
// routers that resolve tenants before invoking the handler).
func WithTenant(ctx context.Context, code string) context.Context {
	return context.WithValue(ctx, ContextKey("tenant"), code)
}

// TenantFromContext returns the tenant code stored by WithTenant.
func TenantFromContext(ctx context.Context) string {
	code, _ := ctx.Value(ContextKey("tenant")).(string)
	return code
}
