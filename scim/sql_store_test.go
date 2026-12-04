package scim_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/ory/kratos/scim"
)

func newSQLiteStore(t *testing.T) (*scim.SQLStore, *sql.DB, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "scim-sync.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(context.Background(), "PRAGMA foreign_keys = ON")
	require.NoError(t, err)

	store := scim.NewSQLStore(db, scim.DialectSQLite)
	require.NoError(t, store.Migrate(context.Background()))
	t.Cleanup(func() { _ = db.Close() })
	return store, db, dbPath
}

func openSQLiteFile(t *testing.T, dbPath string) (*scim.SQLStore, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dbPath)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(context.Background(), "PRAGMA foreign_keys = ON")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return scim.NewSQLStore(db, scim.DialectSQLite), db
}

func TestSQLStoreThreeLevelPersistenceAndResume(t *testing.T) {
	ctx := context.Background()
	store, db, dbPath := newSQLiteStore(t)
	app := newFakeApplier()
	svc := scim.NewService(store, app,
		scim.WithReferenceChecker(&scim.GroupReferenceChecker{Directory: scim.NewMemoryGroupDirectory()}),
	)
	tenant, err := svc.RegisterTenant(ctx, "acme-sql", "Acme SQL")
	require.NoError(t, err)

	batch, err := svc.Submit(ctx, "acme-sql", scim.BatchSpec{Entries: []scim.EntryInput{
		userInput("sql-1", ""),
		userInput("sql-2", ""),
	}})
	require.NoError(t, err)

	report, err := svc.ProcessBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.True(t, report.AllApplied())
	assert.Equal(t, 2, app.CallCount())

	var tenantCount, batchCount, entryCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_sync_tenants`).Scan(&tenantCount))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_sync_batches`).Scan(&batchCount))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_sync_entries`).Scan(&entryCount))
	assert.Equal(t, 1, tenantCount)
	assert.Equal(t, 1, batchCount)
	assert.Equal(t, 2, entryCount)

	storedBatch, err := store.GetBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchCompleted, storedBatch.State)
	assert.Equal(t, 2, storedBatch.Position, "checkpoint cursor advances to the last committed seq")
	assert.Equal(t, 2, storedBatch.AppliedCount)

	// Reopen the database from disk and resume with a fresh service/applier:
	// applied entries are skipped purely from persisted state.
	reopened, db2 := openSQLiteFile(t, dbPath)
	require.NoError(t, reopened.Migrate(ctx)) // IF NOT EXISTS is a no-op
	freshApp := newFakeApplier()
	resumedSvc := scim.NewService(reopened, freshApp)
	resumed, err := resumedSvc.Resume(ctx, batch.ID)
	require.NoError(t, err)
	assert.True(t, resumed.AllApplied())
	assert.Equal(t, 0, freshApp.CallCount(), "resume must not re-apply applied entries")
	_ = db2

	// The entry status CHECK constraint enforces the three-value contract.
	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_entries
		(id, tenant_id, batch_id, seq, dedup_key, status)
		VALUES (?, ?, ?, 99, 'bad-status-key', 'done')`,
		uuid.Must(uuid.NewV4()).String(), tenant.ID.String(), batch.ID.String())
	require.Error(t, err, "status outside pending/applied/failed must be rejected")

	// Foreign key enforcement: a batch cannot reference a missing tenant.
	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_batches
		(id, tenant_id, state) VALUES (?, ?, 'pending')`,
		uuid.Must(uuid.NewV4()).String(), uuid.Must(uuid.NewV4()).String())
	require.Error(t, err, "batch with unknown tenant must violate FK")

	// The unique (tenant, batch, dedup_key) constraint rejects duplicate rows.
	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_entries
		(id, tenant_id, batch_id, seq, dedup_key, status)
		VALUES (?, ?, ?, 1, 'sql-1', 'pending')`,
		uuid.Must(uuid.NewV4()).String(), tenant.ID.String(), batch.ID.String())
	require.Error(t, err, "duplicate dedup key within a batch must be rejected")
}

func TestSQLStoreFailureClassificationAndRetry(t *testing.T) {
	ctx := context.Background()
	store, _, _ := newSQLiteStore(t)
	app := newFakeApplier()
	app.fail["sql-bad"] = fmt.Errorf("temporary: %w", scim.ErrInvalidEntry)
	groups := scim.NewMemoryGroupDirectory()
	svc := scim.NewService(store, app, scim.WithReferenceChecker(&scim.GroupReferenceChecker{Directory: groups}))
	_, err := svc.RegisterTenant(ctx, "acme-retry", "")
	require.NoError(t, err)
	other, err := svc.RegisterTenant(ctx, "beta-retry", "")
	require.NoError(t, err)
	groups.Put(&scim.Group{ID: "g-foreign", TenantID: other.ID})

	batch, err := svc.Submit(ctx, "acme-retry", scim.BatchSpec{Entries: []scim.EntryInput{
		userInput("sql-ok", ""),
		userInput("sql-bad", ""),
		{Key: "sql-cross", ResourceType: scim.ResourceUser, Payload: mustJSON(t, map[string]any{"u": 1}), GroupRefs: []string{"g-foreign"}},
	}})
	require.NoError(t, err)

	report, err := svc.ProcessBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchPartial, report.State)
	assert.Equal(t, scim.FailureInvalidEntry, entryResultByKey(report, "sql-bad").Category)
	assert.Equal(t, scim.FailureGroupCrossTenant, entryResultByKey(report, "sql-cross").Category)

	entries, err := store.ListEntries(ctx, batch.ID)
	require.NoError(t, err)
	byKey := make(map[string]*scim.Entry, len(entries))
	for _, entry := range entries {
		byKey[entry.DedupKey] = entry
	}
	assert.Equal(t, scim.StatusFailed, byKey["sql-bad"].Status)
	assert.Equal(t, scim.FailureInvalidEntry, byKey["sql-bad"].FailureCategory)
	assert.Equal(t, scim.StatusFailed, byKey["sql-cross"].Status)
	assert.Equal(t, scim.FailureGroupCrossTenant, byKey["sql-cross"].FailureCategory)
	assert.Equal(t, scim.StatusApplied, byKey["sql-ok"].Status)

	// Fix the failing entry and force a retry; the cross-tenant entry is
	// reset too but fails classification again before the applier runs.
	delete(app.fail, "sql-bad")
	retried, err := svc.RetryFailedBatch(ctx, batch.ID, true)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchPartial, retried.State)
	assert.Equal(t, scim.StatusApplied, entryResultByKey(retried, "sql-bad").Status)
	assert.Equal(t, scim.FailureGroupCrossTenant, entryResultByKey(retried, "sql-cross").Category)
}
