// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/gofrs/uuid"
)

// Dialect selects the SQL dialect used by a SQLStore.
type Dialect string

const (
	DialectSQLite    Dialect = "sqlite"
	DialectPostgres  Dialect = "postgres"
	DialectMySQL     Dialect = "mysql"
	DialectCockroach Dialect = "cockroach"
)

//go:embed schema/*.sql
var schemaFS embed.FS

// SQLStore is a database/sql backed Store for the three-level model. It is
// dialect-aware for placeholder style and ships the canonical DDL in
// schema/<dialect>.sql via Migrate.
type SQLStore struct {
	db      *sql.DB
	dialect Dialect
}

// NewSQLStore wraps db. The dialect defaults to sqlite when empty/unknown.
func NewSQLStore(db *sql.DB, dialect Dialect) *SQLStore {
	switch dialect {
	case DialectPostgres, DialectMySQL, DialectCockroach, DialectSQLite:
		return &SQLStore{db: db, dialect: dialect}
	default:
		return &SQLStore{db: db, dialect: DialectSQLite}
	}
}

// DB exposes the underlying handle for callers that need transactions or
// health checks.
func (s *SQLStore) DB() *sql.DB { return s.db }

// Migrate executes the embedded DDL for the store dialect. Statements are
// separated by semicolons; the shipped DDL contains no triggers or stored
// procedures.
func (s *SQLStore) Migrate(ctx context.Context) error {
	raw, err := schemaFS.ReadFile("schema/" + string(s.dialect) + ".sql")
	if err != nil {
		return fmt.Errorf("scim: read schema for dialect %q: %w", s.dialect, err)
	}
	for _, stmt := range splitSQLStatements(string(raw)) {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("scim: migrate (%s): %w", s.dialect, err)
		}
	}
	return nil
}

func splitSQLStatements(script string) []string {
	var statements []string
	var current strings.Builder
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") {
			continue
		}
		current.WriteString(line)
		current.WriteByte('\n')
		if strings.HasSuffix(trimmed, ";") {
			stmt := strings.TrimSpace(current.String())
			if stmt != "" {
				statements = append(statements, strings.TrimSuffix(stmt, ";"))
			}
			current.Reset()
		}
	}
	if tail := strings.TrimSpace(current.String()); tail != "" {
		statements = append(statements, tail)
	}
	return statements
}

// rebind converts the portable "?" placeholders to numbered $n placeholders
// for PostgreSQL/CockroachDB. MySQL and SQLite accept "?".
func (s *SQLStore) rebind(query string) string {
	if s.dialect != DialectPostgres && s.dialect != DialectCockroach {
		return query
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func (s *SQLStore) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	//nolint:gosec // query is a static SQL constant; rebind only rewrites placeholder style and all values are bound.
	return s.db.ExecContext(ctx, s.rebind(query), args...)
}

func (s *SQLStore) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	//nolint:gosec // query is a static SQL constant; rebind only rewrites placeholder style and all values are bound.
	return s.db.QueryRowContext(ctx, s.rebind(query), args...)
}

func (s *SQLStore) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	//nolint:gosec // query is a static SQL constant; rebind only rewrites placeholder style and all values are bound.
	return s.db.QueryContext(ctx, s.rebind(query), args...)
}

func nullableTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

func nullableString(v string) any {
	if v == "" {
		return nil
	}
	return v
}

const tenantColumns = `id, code, name, status, created_at, updated_at`

func scanTenant(scanner interface{ Scan(...any) error }) (*Tenant, error) {
	var id, code, name, status string
	var createdAt, updatedAt sql.NullTime
	if err := scanner.Scan(&id, &code, &name, &status, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	tenantID, err := uuid.FromString(id)
	if err != nil {
		return nil, fmt.Errorf("scim: invalid tenant id %q: %w", id, err)
	}
	return &Tenant{
		ID:        tenantID,
		Code:      code,
		Name:      name,
		Status:    TenantStatus(status),
		CreatedAt: createdAt.Time.UTC(),
		UpdatedAt: updatedAt.Time.UTC(),
	}, nil
}

// CreateTenant implements Store.
func (s *SQLStore) CreateTenant(ctx context.Context, tenant *Tenant) error {
	if tenant == nil || tenant.ID == uuid.Nil || tenant.Code == "" {
		return ErrInvalidEntry
	}
	_, err := s.exec(ctx, `INSERT INTO scim_sync_tenants
		(id, code, name, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		tenant.ID.String(), tenant.Code, tenant.Name, string(tenant.Status),
		tenant.CreatedAt.UTC(), tenant.UpdatedAt.UTC())
	return err
}

// GetTenantByCode implements Store.
func (s *SQLStore) GetTenantByCode(ctx context.Context, code string) (*Tenant, error) {
	tenant, err := scanTenant(s.queryRow(ctx,
		`SELECT `+tenantColumns+` FROM scim_sync_tenants WHERE code = ?`, code))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: code %q", ErrTenantNotFound, code)
	}
	if err != nil {
		return nil, err
	}
	return tenant, nil
}

// GetTenant implements Store.
func (s *SQLStore) GetTenant(ctx context.Context, id uuid.UUID) (*Tenant, error) {
	tenant, err := scanTenant(s.queryRow(ctx,
		`SELECT `+tenantColumns+` FROM scim_sync_tenants WHERE id = ?`, id.String()))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: id %s", ErrTenantNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return tenant, nil
}

const batchColumns = `id, tenant_id, external_batch_id, source, state, position, total,
	applied_count, failed_count, duplicate_count, last_error_category,
	created_at, updated_at, started_at, finished_at`

func scanBatch(scanner interface{ Scan(...any) error }) (*Batch, error) {
	var id, tenantID, source, state, lastCategory string
	var externalID sql.NullString
	var position, total, applied, failed, duplicates int
	var createdAt, updatedAt, startedAt, finishedAt sql.NullTime
	if err := scanner.Scan(
		&id, &tenantID, &externalID, &source, &state, &position, &total,
		&applied, &failed, &duplicates, &lastCategory,
		&createdAt, &updatedAt, &startedAt, &finishedAt,
	); err != nil {
		return nil, err
	}
	batchID, err := uuid.FromString(id)
	if err != nil {
		return nil, fmt.Errorf("scim: invalid batch id %q: %w", id, err)
	}
	tenantUUID, err := uuid.FromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("scim: invalid tenant id %q: %w", tenantID, err)
	}
	batch := &Batch{
		ID:                batchID,
		TenantID:          tenantUUID,
		ExternalID:        externalID.String,
		Source:            source,
		State:             BatchState(state),
		Position:          position,
		Total:             total,
		AppliedCount:      applied,
		FailedCount:       failed,
		DuplicateCount:    duplicates,
		LastErrorCategory: FailureCategory(lastCategory),
		CreatedAt:         createdAt.Time.UTC(),
		UpdatedAt:         updatedAt.Time.UTC(),
	}
	if startedAt.Valid {
		t := startedAt.Time.UTC()
		batch.StartedAt = &t
	}
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		batch.FinishedAt = &t
	}
	return batch, nil
}

// CreateBatch implements Store: batch and entries are inserted in one tx.
func (s *SQLStore) CreateBatch(ctx context.Context, batch *Batch, entries []*Entry) error {
	if batch == nil || batch.ID == uuid.Nil || batch.TenantID == uuid.Nil {
		return ErrInvalidEntry
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, s.rebind(insertBatchSQL), //nolint:gosec // static INSERT with bound parameters
		batch.ID.String(), batch.TenantID.String(), nullableString(batch.ExternalID),
		batch.Source, string(batch.State), batch.Position, batch.Total,
		batch.AppliedCount, batch.FailedCount, batch.DuplicateCount,
		string(batch.LastErrorCategory),
		batch.CreatedAt.UTC(), batch.UpdatedAt.UTC(),
		nullableTime(batch.StartedAt), nullableTime(batch.FinishedAt)); err != nil {
		return err
	}

	for _, entry := range entries {
		groupRefs, err := json.Marshal(entry.GroupRefs)
		if err != nil {
			return err
		}
		payload := entry.Payload
		if len(payload) == 0 {
			payload = json.RawMessage(`{}`)
		}
		if _, err := tx.ExecContext(ctx, s.rebind(insertEntrySQL), //nolint:gosec // static INSERT with bound parameters
			entry.ID.String(), entry.TenantID.String(), entry.BatchID.String(), entry.Seq,
			entry.DedupKey, entry.ResourceType, []byte(payload), []byte(groupRefs),
			string(entry.Status), entry.Attempts, string(entry.FailureCategory),
			entry.FailureCode, entry.FailureMessage, identityIDString(entry.AppliedIdentityID),
			entry.CreatedAt.UTC(), entry.UpdatedAt.UTC(), nullableTime(entry.LastAttemptAt)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const insertBatchSQL = `INSERT INTO scim_sync_batches
	(id, tenant_id, external_batch_id, source, state, position, total,
		applied_count, failed_count, duplicate_count, last_error_category,
		created_at, updated_at, started_at, finished_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

const insertEntrySQL = `INSERT INTO scim_sync_entries
	(id, tenant_id, batch_id, seq, dedup_key, resource_type, payload, group_refs,
		status, attempts, failure_category, failure_code, failure_message,
		applied_identity_id, created_at, updated_at, last_attempt_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

func identityIDString(id uuid.UUID) string {
	if id == uuid.Nil {
		return ""
	}
	return id.String()
}

// GetBatch implements Store.
func (s *SQLStore) GetBatch(ctx context.Context, id uuid.UUID) (*Batch, error) {
	batch, err := scanBatch(s.queryRow(ctx,
		`SELECT `+batchColumns+` FROM scim_sync_batches WHERE id = ?`, id.String()))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: batch %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return batch, nil
}

// GetBatchByExternalID implements Store.
func (s *SQLStore) GetBatchByExternalID(ctx context.Context, tenantID uuid.UUID, externalID string) (*Batch, error) {
	batch, err := scanBatch(s.queryRow(ctx,
		`SELECT `+batchColumns+` FROM scim_sync_batches
		 WHERE tenant_id = ? AND external_batch_id = ?`, tenantID.String(), externalID))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: external batch %q", ErrNotFound, externalID)
	}
	if err != nil {
		return nil, err
	}
	return batch, nil
}

// ListBatchesByTenant implements Store.
func (s *SQLStore) ListBatchesByTenant(ctx context.Context, tenantID uuid.UUID) ([]*Batch, error) {
	rows, err := s.query(ctx,
		`SELECT `+batchColumns+` FROM scim_sync_batches WHERE tenant_id = ? ORDER BY created_at ASC, id ASC`,
		tenantID.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Batch
	for rows.Next() {
		batch, err := scanBatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, batch)
	}
	return out, rows.Err()
}

const entryColumns = `id, tenant_id, batch_id, seq, dedup_key, resource_type, payload, group_refs,
	status, attempts, failure_category, failure_code, failure_message,
	applied_identity_id, created_at, updated_at, last_attempt_at`

func scanEntry(scanner interface{ Scan(...any) error }) (*Entry, error) {
	var id, tenantID, batchID, dedupKey, resourceType string
	var payload, groupRefs []byte
	var status, category, code, message, appliedIdentity string
	var seq, attempts int
	var createdAt, updatedAt, lastAttempt sql.NullTime
	if err := scanner.Scan(
		&id, &tenantID, &batchID, &seq, &dedupKey, &resourceType, &payload, &groupRefs,
		&status, &attempts, &category, &code, &message, &appliedIdentity,
		&createdAt, &updatedAt, &lastAttempt,
	); err != nil {
		return nil, err
	}
	entryID, err := uuid.FromString(id)
	if err != nil {
		return nil, fmt.Errorf("scim: invalid entry id %q: %w", id, err)
	}
	tenantUUID, err := uuid.FromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("scim: invalid tenant id %q: %w", tenantID, err)
	}
	batchUUID, err := uuid.FromString(batchID)
	if err != nil {
		return nil, fmt.Errorf("scim: invalid batch id %q: %w", batchID, err)
	}
	var refs []string
	if len(groupRefs) > 0 {
		if err := json.Unmarshal(groupRefs, &refs); err != nil {
			return nil, fmt.Errorf("scim: invalid group_refs for entry %s: %w", id, err)
		}
	}
	entry := &Entry{
		ID:              entryID,
		TenantID:        tenantUUID,
		BatchID:         batchUUID,
		Seq:             seq,
		DedupKey:        dedupKey,
		ResourceType:    resourceType,
		Payload:         append(json.RawMessage(nil), payload...),
		GroupRefs:       refs,
		Status:          EntryStatus(status),
		Attempts:        attempts,
		FailureCategory: FailureCategory(category),
		FailureCode:     code,
		FailureMessage:  message,
		CreatedAt:       createdAt.Time.UTC(),
		UpdatedAt:       updatedAt.Time.UTC(),
	}
	if appliedIdentity != "" {
		if parsed, err := uuid.FromString(appliedIdentity); err == nil {
			entry.AppliedIdentityID = parsed
		}
	}
	if lastAttempt.Valid {
		t := lastAttempt.Time.UTC()
		entry.LastAttemptAt = &t
	}
	return entry, nil
}

// ListEntries implements Store, ordered by Seq for deterministic scheduling.
func (s *SQLStore) ListEntries(ctx context.Context, batchID uuid.UUID) ([]*Entry, error) {
	rows, err := s.query(ctx,
		`SELECT `+entryColumns+` FROM scim_sync_entries WHERE batch_id = ? ORDER BY seq ASC, id ASC`,
		batchID.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Entry
	for rows.Next() {
		entry, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

// MarkBatchStarted implements Store.
func (s *SQLStore) MarkBatchStarted(ctx context.Context, batchID uuid.UUID, at time.Time) error {
	_, err := s.exec(ctx, `UPDATE scim_sync_batches SET state = 'running', started_at = ?, updated_at = ?
		WHERE id = ?`, at.UTC(), at.UTC(), batchID.String())
	return err
}

// CommitEntry implements Store: entry transition and checkpoint advance are
// committed in one transaction.
func (s *SQLStore) CommitEntry(ctx context.Context, commit EntryCommit) error {
	entry := commit.Entry
	if entry == nil {
		return ErrInvalidEntry
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, s.rebind(updateEntrySQL), //nolint:gosec // static UPDATE with bound parameters
		string(entry.Status), entry.Attempts, string(entry.FailureCategory),
		entry.FailureCode, entry.FailureMessage, identityIDString(entry.AppliedIdentityID),
		entry.UpdatedAt.UTC(), nullableTime(entry.LastAttemptAt), entry.ID.String()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.rebind(updateBatchCheckpointSQL), //nolint:gosec // static UPDATE with bound parameters
		commit.Position, entry.UpdatedAt.UTC(), entry.BatchID.String()); err != nil {
		return err
	}
	return tx.Commit()
}

const updateEntrySQL = `UPDATE scim_sync_entries SET
	status = ?, attempts = ?, failure_category = ?, failure_code = ?,
	failure_message = ?, applied_identity_id = ?, updated_at = ?, last_attempt_at = ?
	WHERE id = ?`

const updateBatchCheckpointSQL = `UPDATE scim_sync_batches
	SET position = ?, updated_at = ?,
	    state = CASE WHEN state = 'pending' THEN 'running' ELSE state END
	WHERE id = ?`

// FinalizeBatch implements Store.
func (s *SQLStore) FinalizeBatch(ctx context.Context, batchID uuid.UUID, final BatchFinalization) error {
	_, err := s.exec(ctx, `UPDATE scim_sync_batches
		SET state = ?, applied_count = ?, failed_count = ?, duplicate_count = ?,
		    finished_at = ?, updated_at = ?
		WHERE id = ?`,
		string(final.State), final.AppliedCount, final.FailedCount, final.DuplicateCount,
		final.FinishedAt.UTC(), final.FinishedAt.UTC(), batchID.String())
	return err
}

// ResetFailedEntries implements Store.
func (s *SQLStore) ResetFailedEntries(ctx context.Context, batchID uuid.UUID, policy RetryPolicy, force bool) (int, error) {
	now := time.Now().UTC()
	if force {
		res, err := s.exec(ctx, `UPDATE scim_sync_entries SET status = 'pending', updated_at = ?
			WHERE batch_id = ? AND status = 'failed'`, now, batchID.String())
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		return int(n), nil
	}
	// Non-forced reset only touches retryable categories under the attempt
	// budget. Category lists are static domain knowledge mirrored in SQL.
	retryable := []string{
		string(FailureTransient), string(FailureGroupNotFound),
		string(FailureApplierError), string(FailureInternal),
	}
	placeholders := strings.Repeat("?,", len(retryable))
	placeholders = strings.TrimSuffix(placeholders, ",")
	args := make([]any, 0, len(retryable)+3)
	args = append(args, now)
	args = append(args, batchID.String())
	args = append(args, policy.MaxAttemptsOrZero())
	for _, category := range retryable {
		args = append(args, category)
	}
	query := `UPDATE scim_sync_entries SET status = 'pending', updated_at = ?
		WHERE batch_id = ? AND status = 'failed' AND attempts < ?
		  AND failure_category IN (` + placeholders + `)`
	res, err := s.exec(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// FindAppliedByKey implements Store.
func (s *SQLStore) FindAppliedByKey(ctx context.Context, tenantID uuid.UUID, dedupKey string) (*Entry, error) {
	entry, err := scanEntry(s.queryRow(ctx,
		`SELECT `+entryColumns+` FROM scim_sync_entries
		 WHERE tenant_id = ? AND dedup_key = ? AND status = 'applied'
		 ORDER BY updated_at DESC, id DESC LIMIT 1`,
		tenantID.String(), dedupKey))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: applied entry for tenant %s key %q", ErrNotFound, tenantID, dedupKey)
	}
	if err != nil {
		return nil, err
	}
	return entry, nil
}
