// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gofrs/uuid"
)

// Option configures a Service.
type Option func(*Service)

// WithRetryPolicy overrides the retry policy used by resumed runs.
func WithRetryPolicy(policy RetryPolicy) Option {
	return func(s *Service) { s.policy = policy }
}

// WithClock overrides the clock (mainly for tests).
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// WithReferenceChecker installs a cross-resource reference validator (for
// example the tenant-scoped group checker).
func WithReferenceChecker(checker ReferenceChecker) Option {
	return func(s *Service) { s.references = checker }
}

// Service is the tenant-isolated SCIM batch sync coordinator. It owns the
// state-machine loop, the resume checkpoint and the failure classification.
type Service struct {
	store      Store
	applier    EntryApplier
	references ReferenceChecker
	policy     RetryPolicy
	now        func() time.Time
}

// NewService creates a sync Service. store is the three-level persistence,
// applier applies entries to the identity model.
func NewService(store Store, applier EntryApplier, opts ...Option) *Service {
	s := &Service{
		store:   store,
		applier: applier,
		policy:  DefaultRetryPolicy(),
		now:     func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// RegisterTenant registers (or returns the existing) tenant by code.
func (s *Service) RegisterTenant(ctx context.Context, code, name string) (*Tenant, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, NewSyncError(FailureInvalidEntry, "empty_tenant_code", ErrInvalidEntry)
	}
	if existing, err := s.store.GetTenantByCode(ctx, code); err == nil {
		return existing, nil
	} else if !IsNotFound(err) {
		return nil, err
	}
	now := s.now()
	tenant := &Tenant{
		ID:        uuid.Must(uuid.NewV4()),
		Code:      code,
		Name:      name,
		Status:    TenantActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.store.CreateTenant(ctx, tenant); err != nil {
		if IsDuplicate(err) {
			return s.store.GetTenantByCode(ctx, code)
		}
		return nil, err
	}
	return tenant, nil
}

// IsDuplicate reports whether err wraps ErrDuplicate.
func IsDuplicate(err error) bool { return errors.Is(err, ErrDuplicate) }

// Submit validates the tenant, builds the tenant-batch-entry rows and persists
// them atomically. An unknown tenant returns a classified
// FailureTenantNotFound error and creates nothing. Duplicate items inside the
// same payload are collapsed by dedup key and counted. A repeated
// ExternalID for the same tenant returns the existing batch (idempotent
// submission) so the caller can resume it.
func (s *Service) Submit(ctx context.Context, tenantCode string, spec BatchSpec) (*Batch, error) {
	tenantCode = strings.TrimSpace(tenantCode)
	if tenantCode == "" {
		return nil, NewSyncError(FailureInvalidEntry, "empty_tenant_code", ErrInvalidEntry)
	}
	tenant, err := s.store.GetTenantByCode(ctx, tenantCode)
	if err != nil {
		if IsNotFound(err) {
			return nil, NewSyncError(FailureTenantNotFound, "tenant_not_found",
				fmt.Errorf("%w: code %q", ErrTenantNotFound, tenantCode))
		}
		return nil, err
	}
	if tenant.Status == TenantDisabled {
		return nil, NewSyncError(FailureTenantDisabled, "tenant_disabled",
			fmt.Errorf("%w: code %q", ErrTenantDisabled, tenantCode))
	}

	externalID := strings.TrimSpace(spec.ExternalID)
	if externalID != "" {
		if existing, err := s.store.GetBatchByExternalID(ctx, tenant.ID, externalID); err == nil {
			return existing, nil
		} else if !IsNotFound(err) {
			return nil, err
		}
	}

	now := s.now()
	batch := &Batch{
		ID:         uuid.Must(uuid.NewV4()),
		TenantID:   tenant.ID,
		ExternalID: externalID,
		Source:     defaultString(strings.TrimSpace(spec.Source), SourceSCIMBulk),
		State:      BatchPending,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	entries, duplicateCount := s.buildEntries(tenant.ID, batch.ID, spec.Entries, now)
	batch.Total = len(entries)
	batch.DuplicateCount = duplicateCount

	if err := s.store.CreateBatch(ctx, batch, entries); err != nil {
		return nil, err
	}
	return batch, nil
}

// buildEntries converts inputs to persisted Entry rows. It never rejects the
// whole batch for one bad item: malformed payloads become pending entries
// that the state machine classifies as invalid_entry during processing.
func (s *Service) buildEntries(tenantID, batchID uuid.UUID, inputs []EntryInput, now time.Time) ([]*Entry, int) {
	entries := make([]*Entry, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	duplicates := 0
	for seq, input := range inputs {
		payload := input.Payload
		if len(payload) == 0 {
			payload = json.RawMessage(`{}`)
		}
		resourceType := strings.TrimSpace(input.ResourceType)
		if resourceType == "" {
			resourceType = ResourceUser
		}
		key := strings.TrimSpace(input.Key)
		if key == "" {
			key = DeriveDedupKey(resourceType, payload, seq)
		}
		if _, dup := seen[key]; dup {
			duplicates++
			continue
		}
		seen[key] = struct{}{}
		refs := append([]string(nil), input.GroupRefs...)
		entries = append(entries, &Entry{
			ID:           uuid.Must(uuid.NewV4()),
			TenantID:     tenantID,
			BatchID:      batchID,
			Seq:          seq,
			DedupKey:     key,
			ResourceType: resourceType,
			Payload:      append(json.RawMessage(nil), payload...),
			GroupRefs:    refs,
			Status:       StatusPending,
			CreatedAt:    now,
			UpdatedAt:    now,
		})
	}
	return entries, duplicates
}

// DeriveDedupKey produces a stable tenant-scoped logical key for an entry
// without an explicit Key. It prefers natural SCIM identifiers and falls back
// to a content hash so identical payloads map to the same key.
func DeriveDedupKey(resourceType string, payload json.RawMessage, seq int) string {
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err == nil {
		for _, field := range []string{"externalId", "external_id", "scimId", "id", "userName", "name", "value"} {
			if v, ok := doc[field]; ok {
				if text, ok := v.(string); ok && strings.TrimSpace(text) != "" {
					return resourceType + ":" + strings.TrimSpace(text)
				}
			}
		}
	}
	sum := sha256.Sum256(payload)
	return fmt.Sprintf("%s:hash:%s:seq-%d", resourceType, hex.EncodeToString(sum[:])[:16], seq)
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// ProcessBatch runs the state machine for one batch. It is resumable:
// applied entries are skipped via the plan, pending entries are processed and
// retry-eligible failed entries are attempted again. Every entry outcome is
// committed atomically with the checkpoint position. Entry-level failures are
// returned in the report; only persistence/infrastructure errors return a Go
// error.
func (s *Service) ProcessBatch(ctx context.Context, batchID uuid.UUID) (*BatchReport, error) {
	batch, err := s.store.GetBatch(ctx, batchID)
	if err != nil {
		return nil, err
	}
	entries, err := s.store.ListEntries(ctx, batchID)
	if err != nil {
		return nil, err
	}

	startedAt := s.now()
	if batch.State == BatchPending || batch.State == BatchRunning {
		if err := s.store.MarkBatchStarted(ctx, batchID, startedAt); err != nil {
			return nil, err
		}
		batch.State = BatchRunning
		batch.StartedAt = &startedAt
	}

	plan, err := BuildPlan(batch, entries, s.policy)
	if err != nil {
		return nil, err
	}

	tenant, tenantErr := s.store.GetTenant(ctx, batch.TenantID)
	if tenantErr != nil {
		// The foreign key guarantees existence; degrade to a classified
		// tenant failure for every entry rather than aborting.
		tenant = &Tenant{ID: batch.TenantID, Code: batch.TenantID.String()}
	}

	report := &BatchReport{
		BatchID:    batch.ID,
		TenantID:   batch.TenantID,
		Total:      batch.Total,
		Duplicates: batch.DuplicateCount,
		StartedAt:  startedAt,
		Entries:    make([]EntryResult, 0, len(plan.Decisions)),
	}

	var applied, failed, redeliveredDuplicates int
	for _, decision := range plan.Decisions {
		result, commitErr := s.processDecision(ctx, tenant, batch, decision)
		if commitErr != nil {
			return report, commitErr
		}
		report.Entries = append(report.Entries, result)
		switch result.Status {
		case StatusApplied:
			applied++
			if result.Duplicate {
				redeliveredDuplicates++
			}
		case StatusFailed:
			failed++
		}
	}

	finalState := DeriveBatchState(entries)
	finishedAt := s.now()
	finalization := BatchFinalization{
		State:          finalState,
		AppliedCount:   applied,
		FailedCount:    failed,
		DuplicateCount: batch.DuplicateCount + redeliveredDuplicates,
		FinishedAt:     finishedAt,
	}
	if err := s.store.FinalizeBatch(ctx, batch.ID, finalization); err != nil {
		return report, err
	}

	report.State = finalState
	report.Applied = applied
	report.Failed = failed
	report.Duplicates = batch.DuplicateCount + redeliveredDuplicates
	report.Position = len(entries)
	report.FinishedAt = finishedAt
	report.Duration = finishedAt.Sub(startedAt)
	return report, nil
}

// processDecision executes one scheduled decision and persists its transition.
func (s *Service) processDecision(ctx context.Context, tenant *Tenant, batch *Batch, decision Decision) (EntryResult, error) {
	entry := decision.Entry
	result := EntryResult{
		EntryID:  entry.ID,
		Seq:      entry.Seq,
		Key:      entry.DedupKey,
		Attempts: entry.Attempts,
	}
	now := s.now()

	switch decision.Action {
	case ActionSkipApplied:
		result.Status = StatusApplied
		result.IdentityID = entry.AppliedIdentityID
		result.Attempts = entry.Attempts
		result.Message = decision.Reason
		return result, nil

	case ActionSkipParked:
		result.Status = StatusFailed
		result.Category = entry.FailureCategory
		result.Retryable = entry.FailureCategory.Retryable()
		result.Message = entry.FailureMessage
		result.Attempts = entry.Attempts
		return result, nil

	case ActionDedupe:
		result.Status = entry.Status
		result.Category = entry.FailureCategory
		result.Message = decision.Reason
		return result, nil

	case ActionProcess:
		// continue below
	default:
		return result, fmt.Errorf("%w: unknown action %q", ErrIllegalTransition, decision.Action)
	}

	// Cross-delivery idempotency: an identical tenant-scoped key already
	// applied by an earlier batch is linked as a duplicate instead of being
	// applied again.
	if prior, err := s.store.FindAppliedByKey(ctx, tenant.ID, entry.DedupKey); err == nil && prior != nil && prior.ID != entry.ID {
		outcome := Outcome{Status: StatusApplied, IdentityID: prior.AppliedIdentityID}
		if err := ApplyOutcome(entry, outcome, now); err != nil {
			return result, err
		}
		if err := s.store.CommitEntry(ctx, EntryCommit{Entry: entry, Position: entry.Seq + 1}); err != nil {
			return result, err
		}
		result.Status = StatusApplied
		result.IdentityID = entry.AppliedIdentityID
		result.Duplicate = true
		result.Attempts = entry.Attempts
		result.Message = "duplicate delivery: entry already applied"
		return result, nil
	} else if err != nil && !IsNotFound(err) {
		return result, err
	}

	// Tenant existence/state guard for entries of a resolved tenant.
	if tenant == nil {
		return s.failEntry(ctx, entry, NewSyncError(FailureTenantNotFound, "tenant_not_found", ErrTenantNotFound), now, result)
	}
	if tenant.Status == TenantDisabled {
		return s.failEntry(ctx, entry, NewSyncError(FailureTenantDisabled, "tenant_disabled", ErrTenantDisabled), now, result)
	}

	// Cross-resource reference validation (tenant group ownership etc.).
	if s.references != nil {
		if err := s.references.CheckReferences(ctx, tenant, entry); err != nil {
			return s.failEntry(ctx, entry, Classify(err), now, result)
		}
	}

	// Apply to the identity model with per-entry panic containment so a
	// pathological entry cannot abort the batch or other tenants.
	applyResult, applyErr := s.applySafely(ctx, tenant, entry)
	if applyErr != nil {
		return s.failEntry(ctx, entry, Classify(applyErr), now, result)
	}

	if err := ApplyOutcome(entry, Outcome{Status: StatusApplied, IdentityID: applyResult.IdentityID}, now); err != nil {
		return result, err
	}
	if err := s.store.CommitEntry(ctx, EntryCommit{Entry: entry, Position: entry.Seq + 1}); err != nil {
		return result, err
	}
	result.Status = StatusApplied
	result.IdentityID = entry.AppliedIdentityID
	result.Duplicate = applyResult.Duplicate
	result.Attempts = entry.Attempts
	return result, nil
}

func (s *Service) applySafely(ctx context.Context, tenant *Tenant, entry *Entry) (applyResult ApplyResult, applyErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			applyErr = NewSyncError(FailureInternal, "applier_panic", fmt.Errorf("applier panic: %v", recovered))
		}
	}()
	return s.applier.Apply(ctx, ApplyRequest{Tenant: tenant, Entry: entry})
}

// failEntry records a failed transition and persists it.
func (s *Service) failEntry(ctx context.Context, entry *Entry, failure *SyncError, now time.Time, result EntryResult) (EntryResult, error) {
	if failure == nil {
		failure = NewSyncError(FailureApplierError, "unknown", nil)
	}
	if err := ApplyOutcome(entry, Outcome{Status: StatusFailed, Failure: failure}, now); err != nil {
		return result, err
	}
	if err := s.store.CommitEntry(ctx, EntryCommit{Entry: entry, Position: entry.Seq + 1}); err != nil {
		return result, err
	}
	result.Status = StatusFailed
	result.Category = entry.FailureCategory
	result.Retryable = entry.FailureCategory.Retryable()
	result.Message = entry.FailureMessage
	result.Attempts = entry.Attempts
	return result, nil
}

// RetryFailedBatch explicitly resets failed entries (force resets even
// non-retryable/parked ones after operator action) and then runs the
// resumable state machine.
func (s *Service) RetryFailedBatch(ctx context.Context, batchID uuid.UUID, force bool) (*BatchReport, error) {
	if _, err := s.store.ResetFailedEntries(ctx, batchID, s.policy, force); err != nil {
		return nil, err
	}
	return s.ProcessBatch(ctx, batchID)
}

// Resume is an alias for ProcessBatch that emphasizes checkpoint-driven
// continuation after a crash or restart.
func (s *Service) Resume(ctx context.Context, batchID uuid.UUID) (*BatchReport, error) {
	return s.ProcessBatch(ctx, batchID)
}

// RunTenants processes all batches of the given tenant codes with hard
// tenant isolation. Every tenant (and every batch/entry) failure is captured
// in the returned RunReport; one unknown or failing tenant never prevents
// the others from running.
func (s *Service) RunTenants(ctx context.Context, codes ...string) *RunReport {
	run := &RunReport{Tenants: make([]*TenantReport, 0, len(codes))}
	start := s.now()

	for _, code := range codes {
		report := &TenantReport{TenantCode: code}
		s.runOneTenant(ctx, code, report)
		run.Tenants = append(run.Tenants, report)
	}

	run.Duration = s.now().Sub(start)
	return run
}

func (s *Service) runOneTenant(ctx context.Context, code string, report *TenantReport) {
	defer func() {
		if recovered := recover(); recovered != nil {
			report.Error = NewSyncError(FailureInternal, "tenant_run_panic", fmt.Errorf("tenant %q panicked: %v", code, recovered))
		}
	}()

	tenant, err := s.store.GetTenantByCode(ctx, code)
	if err != nil {
		report.Error = Classify(err)
		return
	}
	report.TenantID = tenant.ID

	batches, err := s.store.ListBatchesByTenant(ctx, tenant.ID)
	if err != nil {
		report.Error = Classify(err)
		return
	}
	for _, batch := range batches {
		batchReport, processErr := s.ProcessBatch(ctx, batch.ID)
		if processErr != nil {
			report.BatchErrors = append(report.BatchErrors, BatchError{BatchID: batch.ID, Error: Classify(processErr)})
			continue
		}
		report.Batches = append(report.Batches, batchReport)
	}
}
