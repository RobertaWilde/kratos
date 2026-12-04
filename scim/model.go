// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package scim implements tenant-isolated SCIM bulk synchronization.
//
// A bulk sync is persisted as three relational levels:
//
//	tenant (scim_sync_tenants)
//	  └── batch (scim_sync_batches)
//	        └── entry (scim_sync_entries)
//
// Every entry runs its own state machine with exactly three legal states
// (pending / applied / failed). Tenants, batches and entries are scheduled
// independently: a failure inside one tenant (or one entry) is classified and
// contained instead of aborting the whole synchronization run. The batch
// checkpoint (position) plus per-entry statuses make a run resumable, and
// failed entries can be retried without re-applying already applied entries.
package scim

import (
	"encoding/json"
	"time"

	"github.com/gofrs/uuid"
)

// EntryStatus is the only legal state of a sync entry.
type EntryStatus string

const (
	// StatusPending means the entry has been persisted but has not yet reached
	// a terminal outcome in the current attempt.
	StatusPending EntryStatus = "pending"
	// StatusApplied means the entry was successfully applied to the identity
	// model (or proven to be a duplicate of an already applied entry).
	StatusApplied EntryStatus = "applied"
	// StatusFailed means the last attempt failed and the entry carries a
	// FailureCategory describing why.
	StatusFailed EntryStatus = "failed"
)

// Valid reports whether s is one of the three allowed entry states.
func (s EntryStatus) Valid() bool {
	switch s {
	case StatusPending, StatusApplied, StatusFailed:
		return true
	default:
		return false
	}
}

// TenantStatus is the lifecycle state of a sync tenant registry record.
type TenantStatus string

const (
	TenantActive   TenantStatus = "active"
	TenantDisabled TenantStatus = "disabled"
)

// BatchState is the aggregate lifecycle of a batch. It is derived from the
// entry states at finalization and persisted as the batch checkpoint state.
type BatchState string

const (
	// BatchPending means the batch was ingested and not started.
	BatchPending BatchState = "pending"
	// BatchRunning means the state machine is currently processing entries.
	BatchRunning BatchState = "running"
	// BatchCompleted means every entry is applied (an empty batch is completed).
	BatchCompleted BatchState = "completed"
	// BatchPartial means at least one entry is applied and at least one entry
	// remains failed (parked or awaiting retry).
	BatchPartial BatchState = "partial"
	// BatchFailed means every entry of a non-empty batch failed.
	BatchFailed BatchState = "failed"
)

// Resource types understood by the SCIM sync engine.
const (
	ResourceUser  = "User"
	ResourceGroup = "Group"
)

// SourceSCIMBulk is the default source label for batches submitted through the
// SCIM bulk endpoint.
const SourceSCIMBulk = "scim-bulk"

// Tenant is the top level of the three-level sync structure. Every batch and
// entry is scoped to exactly one tenant.
type Tenant struct {
	ID        uuid.UUID    `json:"id" db:"id"`
	Code      string       `json:"code" db:"code"`
	Name      string       `json:"name" db:"name"`
	Status    TenantStatus `json:"status" db:"status"`
	CreatedAt time.Time    `json:"created_at" db:"created_at"`
	UpdatedAt time.Time    `json:"updated_at" db:"updated_at"`
}

// Batch is the middle level: one SCIM bulk request (or one resumable sync
// chunk) owned by a tenant. Position is the durable resume cursor: it is the
// number of leading entries (ordered by Seq) whose transition has been
// committed atomically with the entry state.
type Batch struct {
	ID                uuid.UUID       `json:"id" db:"id"`
	TenantID          uuid.UUID       `json:"tenant_id" db:"tenant_id"`
	ExternalID        string          `json:"external_batch_id,omitempty" db:"external_batch_id"`
	Source            string          `json:"source" db:"source"`
	State             BatchState      `json:"state" db:"state"`
	Position          int             `json:"position" db:"position"`
	Total             int             `json:"total" db:"total"`
	AppliedCount      int             `json:"applied_count" db:"applied_count"`
	FailedCount       int             `json:"failed_count" db:"failed_count"`
	DuplicateCount    int             `json:"duplicate_count" db:"duplicate_count"`
	LastErrorCategory FailureCategory `json:"last_error_category,omitempty" db:"last_error_category"`
	CreatedAt         time.Time       `json:"created_at" db:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at" db:"updated_at"`
	StartedAt         *time.Time      `json:"started_at,omitempty" db:"started_at"`
	FinishedAt        *time.Time      `json:"finished_at,omitempty" db:"finished_at"`
}

// Entry is the leaf level of the three-level structure and the unit of
// independent success/failure.
type Entry struct {
	ID                uuid.UUID       `json:"id" db:"id"`
	TenantID          uuid.UUID       `json:"tenant_id" db:"tenant_id"`
	BatchID           uuid.UUID       `json:"batch_id" db:"batch_id"`
	Seq               int             `json:"seq" db:"seq"`
	DedupKey          string          `json:"dedup_key" db:"dedup_key"`
	ResourceType      string          `json:"resource_type" db:"resource_type"`
	Payload           json.RawMessage `json:"payload" db:"payload"`
	GroupRefs         []string        `json:"group_refs,omitempty" db:"group_refs"`
	Status            EntryStatus     `json:"status" db:"status"`
	Attempts          int             `json:"attempts" db:"attempts"`
	FailureCategory   FailureCategory `json:"failure_category,omitempty" db:"failure_category"`
	FailureCode       string          `json:"failure_code,omitempty" db:"failure_code"`
	FailureMessage    string          `json:"failure_message,omitempty" db:"failure_message"`
	AppliedIdentityID uuid.UUID       `json:"applied_identity_id,omitempty" db:"applied_identity_id"`
	CreatedAt         time.Time       `json:"created_at" db:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at" db:"updated_at"`
	LastAttemptAt     *time.Time      `json:"last_attempt_at,omitempty" db:"last_attempt_at"`
}

// EntryInput is one item of a submitted batch.
type EntryInput struct {
	// Key is the stable logical identity of the resource within the tenant
	// (for example "User:alice@example.com" or the SCIM externalId). When
	// empty it is derived deterministically from ResourceType and Payload.
	Key string
	// ResourceType is "User" or "Group"; defaults to ResourceUser.
	ResourceType string
	// Payload is the raw SCIM resource JSON (or a Kratos traits document).
	Payload json.RawMessage
	// GroupRefs are group ids referenced by this entry. If empty, the default
	// reference checker extracts them from the SCIM payload.
	GroupRefs []string
}

// BatchSpec is the input of a batch submission.
type BatchSpec struct {
	// ExternalID is an optional caller-provided idempotency key for the whole
	// bulk request, unique within a tenant.
	ExternalID string
	// Source labels the origin; defaults to SourceSCIMBulk.
	Source string
	// Entries are the batch items. An empty slice is a valid empty batch.
	Entries []EntryInput
}

// EntryResult is the per-entry outcome returned in a BatchReport.
type EntryResult struct {
	EntryID    uuid.UUID       `json:"entry_id"`
	Seq        int             `json:"seq"`
	Key        string          `json:"key"`
	Status     EntryStatus     `json:"status"`
	Attempts   int             `json:"attempts"`
	Category   FailureCategory `json:"failure_category,omitempty"`
	Retryable  bool            `json:"retryable,omitempty"`
	Message    string          `json:"message,omitempty"`
	IdentityID uuid.UUID       `json:"applied_identity_id,omitempty"`
	Duplicate  bool            `json:"duplicate,omitempty"`
}

// BatchReport is the isolated result of processing one batch. Entry-level
// failures are data, not Go errors: the report always carries every entry's
// independent outcome.
type BatchReport struct {
	BatchID    uuid.UUID     `json:"batch_id"`
	TenantID   uuid.UUID     `json:"tenant_id"`
	State      BatchState    `json:"state"`
	Total      int           `json:"total"`
	Applied    int           `json:"applied"`
	Failed     int           `json:"failed"`
	Duplicates int           `json:"duplicates"`
	Position   int           `json:"position"`
	Entries    []EntryResult `json:"entries"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at"`
	Duration   time.Duration `json:"duration"`
}

// AllApplied reports whether every entry of the batch reached applied.
func (r *BatchReport) AllApplied() bool {
	return r != nil && r.Failed == 0
}

// HasFailures reports whether at least one entry ended failed.
func (r *BatchReport) HasFailures() bool {
	return r != nil && r.Failed > 0
}

// BatchError captures a batch that could not be processed due to an
// infrastructure/store error (as opposed to entry-level business failures).
type BatchError struct {
	BatchID uuid.UUID  `json:"batch_id"`
	Error   *SyncError `json:"error"`
}

// TenantReport is the isolated result for one tenant in a multi-tenant run.
type TenantReport struct {
	TenantCode string         `json:"tenant_code"`
	TenantID   uuid.UUID      `json:"tenant_id,omitempty"`
	Batches    []*BatchReport `json:"batches,omitempty"`
	// BatchErrors holds infrastructure failures for individual batches.
	BatchErrors []BatchError `json:"batch_errors,omitempty"`
	// Error is set when the tenant itself could not be resolved or processed
	// (for example the tenant does not exist). It never affects other tenants.
	Error *SyncError `json:"error,omitempty"`
}

// RunReport is the aggregated result of a tenant-isolated run.
type RunReport struct {
	Tenants  []*TenantReport `json:"tenants"`
	Duration time.Duration   `json:"duration"`
}

// TenantReportFor returns the report for a tenant code, or nil.
func (r *RunReport) TenantReportFor(code string) *TenantReport {
	if r == nil {
		return nil
	}
	for _, t := range r.Tenants {
		if t.TenantCode == code {
			return t
		}
	}
	return nil
}
