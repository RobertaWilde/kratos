// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"fmt"
	"time"

	"github.com/gofrs/uuid"
)

// Outcome is the result of one entry attempt.
type Outcome struct {
	// Status is either StatusApplied or StatusFailed.
	Status EntryStatus
	// Failure is the classified failure when Status == StatusFailed.
	Failure *SyncError
	// IdentityID is the Kratos identity created/linked on success.
	IdentityID uuid.UUID
}

// ApplyOutcome is the single state-machine choke point for entry transitions.
//
// Legal transitions are:
//
//	pending -> applied | failed
//	failed  -> applied | failed (a retry attempt)
//	applied -> applied            (idempotent replay; no-op)
//
// Any other transition (for example applied -> failed) is rejected with
// ErrIllegalTransition so a terminal success can never be overwritten by a
// later redelivery.
func ApplyOutcome(entry *Entry, outcome Outcome, now time.Time) error {
	if entry == nil {
		return fmt.Errorf("%w: nil entry", ErrIllegalTransition)
	}
	if !outcome.Status.Valid() || outcome.Status == StatusPending {
		return fmt.Errorf("%w: outcome status must be applied or failed, got %q", ErrIllegalTransition, outcome.Status)
	}

	switch entry.Status {
	case StatusPending, StatusFailed:
		// A fresh attempt (first run or retry).
	case StatusApplied:
		if outcome.Status == StatusApplied {
			// Idempotent replay of an already applied entry.
			entry.UpdatedAt = now
			return nil
		}
		return fmt.Errorf("%w: entry %s is already applied and cannot move to %s", ErrIllegalTransition, entry.ID, outcome.Status)
	default:
		return fmt.Errorf("%w: entry %s has unknown status %q", ErrIllegalTransition, entry.ID, entry.Status)
	}

	entry.Status = outcome.Status
	entry.Attempts++
	entry.LastAttemptAt = &now
	entry.UpdatedAt = now

	if outcome.Status == StatusApplied {
		entry.FailureCategory = ""
		entry.FailureCode = ""
		entry.FailureMessage = ""
		if outcome.IdentityID != uuid.Nil {
			entry.AppliedIdentityID = outcome.IdentityID
		}
		return nil
	}

	if outcome.Failure == nil {
		outcome.Failure = NewSyncError(FailureApplierError, "unknown", nil)
	}
	entry.FailureCategory = outcome.Failure.Category
	entry.FailureCode = outcome.Failure.Code
	entry.FailureMessage = outcome.Failure.Message
	return nil
}

// ResetForRetry moves a failed entry back to pending so it can be scheduled
// again by a resumed run. Applied entries are untouched. Manual retries use
// Store.ResetFailedEntries for a whole batch; this helper is useful for
// single-entry retries and tests.
func ResetForRetry(entry *Entry, now time.Time) error {
	if entry == nil {
		return fmt.Errorf("%w: nil entry", ErrIllegalTransition)
	}
	if entry.Status != StatusFailed {
		return fmt.Errorf("%w: entry %s has status %q, only failed entries can be reset", ErrIllegalTransition, entry.ID, entry.Status)
	}
	entry.Status = StatusPending
	entry.UpdatedAt = now
	return nil
}

// RetryPolicy controls automatic retry of failed entries on resume.
type RetryPolicy struct {
	// MaxAttempts is the maximum number of processing attempts per entry
	// (including the first). Zero defaults to DefaultMaxAttempts.
	MaxAttempts int
}

// DefaultMaxAttempts is the default retry budget per entry.
const DefaultMaxAttempts = 3

// DefaultRetryPolicy returns the policy used by NewService when none is given.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{MaxAttempts: DefaultMaxAttempts}
}

// MaxAttemptsOrZero returns the configured budget or the default.
func (p RetryPolicy) MaxAttemptsOrZero() int {
	if p.MaxAttempts <= 0 {
		return DefaultMaxAttempts
	}
	return p.MaxAttempts
}

// ShouldRetry reports whether a failed entry is eligible for another
// automatic attempt: its category must be retryable and the attempt budget
// must not be exhausted.
func (p RetryPolicy) ShouldRetry(entry *Entry) bool {
	if entry == nil || entry.Status != StatusFailed {
		return false
	}
	if !entry.FailureCategory.Retryable() {
		return false
	}
	return entry.Attempts < p.MaxAttemptsOrZero()
}

// DeriveBatchState computes the aggregate batch state from the final entry
// states. The rules are deterministic and independent of storage.
func DeriveBatchState(entries []*Entry) BatchState {
	if len(entries) == 0 {
		return BatchCompleted
	}
	var applied, failed int
	for _, entry := range entries {
		switch entry.Status {
		case StatusApplied:
			applied++
		case StatusFailed:
			failed++
		}
	}
	switch {
	case failed == 0:
		// All entries applied (any pending entry would indicate an incomplete
		// run; ProcessBatch always drains its plan before finalizing).
		return BatchCompleted
	case applied == 0:
		return BatchFailed
	default:
		return BatchPartial
	}
}
