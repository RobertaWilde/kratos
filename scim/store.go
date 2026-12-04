// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/gofrs/uuid"
)

// Store is the persistence boundary for the tenant-batch-entry three-level
// model. Implementations must make CommitEntry atomic with the batch
// checkpoint advance so a crash never loses the resume position.
type Store interface {
	// Tenants.
	CreateTenant(ctx context.Context, tenant *Tenant) error
	GetTenantByCode(ctx context.Context, code string) (*Tenant, error)
	GetTenant(ctx context.Context, id uuid.UUID) (*Tenant, error)

	// Batches and entries. CreateBatch persists the batch and all its entries
	// atomically (the three-level landing of one sync request).
	CreateBatch(ctx context.Context, batch *Batch, entries []*Entry) error
	GetBatch(ctx context.Context, id uuid.UUID) (*Batch, error)
	GetBatchByExternalID(ctx context.Context, tenantID uuid.UUID, externalID string) (*Batch, error)
	ListBatchesByTenant(ctx context.Context, tenantID uuid.UUID) ([]*Batch, error)
	ListEntries(ctx context.Context, batchID uuid.UUID) ([]*Entry, error)

	// MarkBatchStarted records the running state and start timestamp.
	MarkBatchStarted(ctx context.Context, batchID uuid.UUID, at time.Time) error

	// CommitEntry persists an entry transition together with the batch resume
	// cursor (Position = number of committed leading entries).
	CommitEntry(ctx context.Context, commit EntryCommit) error

	// FinalizeBatch persists the aggregate state and counters at run end.
	FinalizeBatch(ctx context.Context, batchID uuid.UUID, final BatchFinalization) error

	// ResetFailedEntries moves failed entries of a batch back to pending for
	// an explicit retry. When force is false only retryable categories
	// within the attempt budget are reset. Returns the number of reset rows.
	ResetFailedEntries(ctx context.Context, batchID uuid.UUID, policy RetryPolicy, force bool) (int, error)

	// FindAppliedByKey returns the most recent applied entry with the given
	// tenant-scoped dedup key, used for cross-delivery idempotency.
	FindAppliedByKey(ctx context.Context, tenantID uuid.UUID, dedupKey string) (*Entry, error)
}

// EntryCommit is the atomic unit of an entry state transition plus checkpoint.
type EntryCommit struct {
	Entry    *Entry
	Position int
}

// BatchFinalization is the final aggregate snapshot of a batch.
type BatchFinalization struct {
	State          BatchState
	AppliedCount   int
	FailedCount    int
	DuplicateCount int
	FinishedAt     time.Time
}

// MemoryStore is a concurrency-safe in-memory implementation of Store. It is
// the reference three-level table for tests, local runs and the scheduling
// benchmark (storage writes here are in-process map operations).
type MemoryStore struct {
	mu sync.RWMutex

	tenantsByID     map[uuid.UUID]*Tenant
	tenantsByCode   map[string]uuid.UUID
	batchesByID     map[uuid.UUID]*Batch
	batchesByTenant map[uuid.UUID][]uuid.UUID
	batchByExtID    map[string]uuid.UUID
	entriesByBatch  map[uuid.UUID][]*Entry
	entriesByID     map[uuid.UUID]*Entry
}

// NewMemoryStore creates an empty in-memory three-level store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		tenantsByID:     make(map[uuid.UUID]*Tenant),
		tenantsByCode:   make(map[string]uuid.UUID),
		batchesByID:     make(map[uuid.UUID]*Batch),
		batchesByTenant: make(map[uuid.UUID][]uuid.UUID),
		batchByExtID:    make(map[string]uuid.UUID),
		entriesByBatch:  make(map[uuid.UUID][]*Entry),
		entriesByID:     make(map[uuid.UUID]*Entry),
	}
}

func cloneTenant(in *Tenant) *Tenant {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}

func cloneBatch(in *Batch) *Batch {
	if in == nil {
		return nil
	}
	out := *in
	if in.StartedAt != nil {
		t := *in.StartedAt
		out.StartedAt = &t
	}
	if in.FinishedAt != nil {
		t := *in.FinishedAt
		out.FinishedAt = &t
	}
	return &out
}

func cloneEntry(in *Entry) *Entry {
	if in == nil {
		return nil
	}
	out := *in
	if in.Payload != nil {
		out.Payload = append([]byte(nil), in.Payload...)
	}
	if in.GroupRefs != nil {
		out.GroupRefs = append([]string(nil), in.GroupRefs...)
	}
	if in.LastAttemptAt != nil {
		t := *in.LastAttemptAt
		out.LastAttemptAt = &t
	}
	return &out
}

func externalKey(tenantID uuid.UUID, externalID string) string {
	return tenantID.String() + "\x00" + externalID
}

func (s *MemoryStore) CreateTenant(_ context.Context, tenant *Tenant) error {
	if tenant == nil || tenant.ID == uuid.Nil || tenant.Code == "" {
		return ErrInvalidEntry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tenantsByCode[tenant.Code]; exists {
		return fmt.Errorf("%w: tenant code %q", ErrDuplicate, tenant.Code)
	}
	if _, exists := s.tenantsByID[tenant.ID]; exists {
		return fmt.Errorf("%w: tenant id %s", ErrDuplicate, tenant.ID)
	}
	s.tenantsByID[tenant.ID] = cloneTenant(tenant)
	s.tenantsByCode[tenant.Code] = tenant.ID
	return nil
}

func (s *MemoryStore) GetTenantByCode(_ context.Context, code string) (*Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.tenantsByCode[code]
	if !ok {
		return nil, fmt.Errorf("%w: code %q", ErrTenantNotFound, code)
	}
	return cloneTenant(s.tenantsByID[id]), nil
}

func (s *MemoryStore) GetTenant(_ context.Context, id uuid.UUID) (*Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tenant, ok := s.tenantsByID[id]
	if !ok {
		return nil, fmt.Errorf("%w: id %s", ErrTenantNotFound, id)
	}
	return cloneTenant(tenant), nil
}

func (s *MemoryStore) CreateBatch(_ context.Context, batch *Batch, entries []*Entry) error {
	if batch == nil || batch.ID == uuid.Nil || batch.TenantID == uuid.Nil {
		return ErrInvalidEntry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenantsByID[batch.TenantID]; !ok {
		return fmt.Errorf("%w: batch %s references unknown tenant %s", ErrTenantNotFound, batch.ID, batch.TenantID)
	}
	if _, exists := s.batchesByID[batch.ID]; exists {
		return fmt.Errorf("%w: batch id %s", ErrDuplicate, batch.ID)
	}
	if batch.ExternalID != "" {
		key := externalKey(batch.TenantID, batch.ExternalID)
		if _, exists := s.batchByExtID[key]; exists {
			return fmt.Errorf("%w: external batch %q for tenant %s", ErrDuplicate, batch.ExternalID, batch.TenantID)
		}
		s.batchByExtID[key] = batch.ID
	}

	s.batchesByID[batch.ID] = cloneBatch(batch)
	s.batchesByTenant[batch.TenantID] = append(s.batchesByTenant[batch.TenantID], batch.ID)

	storedEntries := make([]*Entry, 0, len(entries))
	seenSeq := make(map[int]struct{}, len(entries))
	seenKey := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry == nil || entry.ID == uuid.Nil || entry.BatchID != batch.ID || entry.TenantID != batch.TenantID {
			return ErrInvalidEntry
		}
		if !entry.Status.Valid() {
			return fmt.Errorf("%w: entry %s status %q", ErrIllegalTransition, entry.ID, entry.Status)
		}
		if _, dup := seenSeq[entry.Seq]; dup {
			return fmt.Errorf("%w: duplicate seq %d in batch %s", ErrDuplicate, entry.Seq, batch.ID)
		}
		seenSeq[entry.Seq] = struct{}{}
		if entry.DedupKey != "" {
			if _, dup := seenKey[entry.DedupKey]; dup {
				return fmt.Errorf("%w: duplicate dedup key %q in batch %s", ErrDuplicate, entry.DedupKey, batch.ID)
			}
			seenKey[entry.DedupKey] = struct{}{}
		}
		stored := cloneEntry(entry)
		storedEntries = append(storedEntries, stored)
		s.entriesByID[entry.ID] = stored
	}
	s.entriesByBatch[batch.ID] = storedEntries
	return nil
}

func (s *MemoryStore) GetBatch(_ context.Context, id uuid.UUID) (*Batch, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	batch, ok := s.batchesByID[id]
	if !ok {
		return nil, fmt.Errorf("%w: batch %s", ErrNotFound, id)
	}
	return cloneBatch(batch), nil
}

func (s *MemoryStore) GetBatchByExternalID(_ context.Context, tenantID uuid.UUID, externalID string) (*Batch, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.batchByExtID[externalKey(tenantID, externalID)]
	if !ok {
		return nil, fmt.Errorf("%w: external batch %q", ErrNotFound, externalID)
	}
	return cloneBatch(s.batchesByID[id]), nil
}

func (s *MemoryStore) ListBatchesByTenant(_ context.Context, tenantID uuid.UUID) ([]*Batch, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := append([]uuid.UUID(nil), s.batchesByTenant[tenantID]...)
	out := make([]*Batch, 0, len(ids))
	for _, id := range ids {
		if batch, ok := s.batchesByID[id]; ok {
			out = append(out, cloneBatch(batch))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) ListEntries(_ context.Context, batchID uuid.UUID) ([]*Entry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entries := s.entriesByBatch[batchID]
	if entries == nil {
		if _, ok := s.batchesByID[batchID]; !ok {
			return nil, fmt.Errorf("%w: batch %s", ErrNotFound, batchID)
		}
		return []*Entry{}, nil
	}
	out := make([]*Entry, 0, len(entries))
	for _, entry := range entries {
		out = append(out, cloneEntry(entry))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

func (s *MemoryStore) MarkBatchStarted(_ context.Context, batchID uuid.UUID, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	batch, ok := s.batchesByID[batchID]
	if !ok {
		return fmt.Errorf("%w: batch %s", ErrNotFound, batchID)
	}
	batch.State = BatchRunning
	batch.StartedAt = &at
	batch.UpdatedAt = at
	return nil
}

func (s *MemoryStore) CommitEntry(_ context.Context, commit EntryCommit) error {
	if commit.Entry == nil {
		return ErrInvalidEntry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entriesByID[commit.Entry.ID]; !ok {
		return fmt.Errorf("%w: entry %s", ErrNotFound, commit.Entry.ID)
	}
	updated := cloneEntry(commit.Entry)
	s.entriesByID[commit.Entry.ID] = updated
	for i, entry := range s.entriesByBatch[commit.Entry.BatchID] {
		if entry.ID == commit.Entry.ID {
			s.entriesByBatch[commit.Entry.BatchID][i] = updated
			break
		}
	}
	if batch, ok := s.batchesByID[commit.Entry.BatchID]; ok {
		batch.Position = commit.Position
		batch.UpdatedAt = commit.Entry.UpdatedAt
		if batch.State == BatchPending {
			batch.State = BatchRunning
		}
	}
	return nil
}

func (s *MemoryStore) FinalizeBatch(_ context.Context, batchID uuid.UUID, final BatchFinalization) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	batch, ok := s.batchesByID[batchID]
	if !ok {
		return fmt.Errorf("%w: batch %s", ErrNotFound, batchID)
	}
	batch.State = final.State
	batch.AppliedCount = final.AppliedCount
	batch.FailedCount = final.FailedCount
	batch.DuplicateCount = final.DuplicateCount
	finished := final.FinishedAt
	batch.FinishedAt = &finished
	batch.UpdatedAt = final.FinishedAt
	return nil
}

func (s *MemoryStore) ResetFailedEntries(_ context.Context, batchID uuid.UUID, policy RetryPolicy, force bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, ok := s.entriesByBatch[batchID]
	if !ok {
		if _, exists := s.batchesByID[batchID]; !exists {
			return 0, fmt.Errorf("%w: batch %s", ErrNotFound, batchID)
		}
		return 0, nil
	}
	now := time.Now().UTC()
	reset := 0
	for _, entry := range entries {
		if entry.Status != StatusFailed {
			continue
		}
		if !force && !policy.ShouldRetry(entry) {
			continue
		}
		entry.Status = StatusPending
		entry.UpdatedAt = now
		reset++
	}
	return reset, nil
}

func (s *MemoryStore) FindAppliedByKey(_ context.Context, tenantID uuid.UUID, dedupKey string) (*Entry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var match *Entry
	for _, entry := range s.entriesByID {
		if entry.TenantID != tenantID || entry.DedupKey != dedupKey || entry.Status != StatusApplied {
			continue
		}
		if match == nil || entry.UpdatedAt.After(match.UpdatedAt) {
			match = entry
		}
	}
	if match == nil {
		return nil, fmt.Errorf("%w: applied entry for tenant %s key %q", ErrNotFound, tenantID, dedupKey)
	}
	return cloneEntry(match), nil
}
