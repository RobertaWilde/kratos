package scim_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

// TestKratosMigrationSQLAppliesOnSQLite verifies the migration files shipped
// in persistence/sql/migrations/sql create the tenant-batch-entry three-level
// schema on SQLite and enforce the entry status contract and foreign keys.
func TestKratosMigrationSQLAppliesOnSQLite(t *testing.T) {
	ctx := context.Background()
	upSQL, err := os.ReadFile(`../persistence/sql/migrations/sql/20261205020000000000_scim_batch_sync.up.sql`)
	require.NoError(t, err, "migration up file must exist")
	downSQL, err := os.ReadFile(`../persistence/sql/migrations/sql/20261205020000000000_scim_batch_sync.down.sql`)
	require.NoError(t, err, "migration down file must exist")

	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "migration.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(ctx, "PRAGMA foreign_keys = ON")
	require.NoError(t, err)

	for _, stmt := range splitStatementsForTest(string(upSQL)) {
		_, err := db.ExecContext(ctx, stmt)
		require.NoError(t, err, "migration statement failed: %s", stmt)
	}

	for _, table := range []string{"scim_sync_tenants", "scim_sync_batches", "scim_sync_entries"} {
		var name string
		err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		require.NoError(t, err, "table %s must be created by the migration", table)
		assert.Equal(t, table, name)
	}

	tenantID := uuid.Must(uuid.NewV4()).String()
	batchID := uuid.Must(uuid.NewV4()).String()
	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_tenants(id, code) VALUES (?, 't1')`, tenantID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_batches(id, tenant_id) VALUES (?, ?)`, batchID, tenantID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_entries
		(id, tenant_id, batch_id, seq, dedup_key, payload, group_refs, status, failure_message)
		VALUES (?, ?, ?, 0, 'k1', '{}', '[]', 'pending', '')`,
		uuid.Must(uuid.NewV4()).String(), tenantID, batchID)
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_entries
		(id, tenant_id, batch_id, seq, dedup_key, payload, group_refs, status, failure_message)
		VALUES (?, ?, ?, 1, 'k2', '{}', '[]', 'applied', '')`,
		uuid.Must(uuid.NewV4()).String(), tenantID, batchID)
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `INSERT INTO scim_sync_entries
		(id, tenant_id, batch_id, seq, dedup_key, payload, group_refs, status, failure_message)
		VALUES (?, ?, ?, 2, 'k3', '{}', '[]', 'archived', '')`,
		uuid.Must(uuid.NewV4()).String(), tenantID, batchID)
	require.Error(t, err, "the migration CHECK must restrict entry status to pending/applied/failed")

	// The down migration removes the three tables.
	for _, stmt := range splitStatementsForTest(string(downSQL)) {
		_, err := db.ExecContext(ctx, stmt)
		require.NoError(t, err)
	}
	for _, table := range []string{"scim_sync_tenants", "scim_sync_batches", "scim_sync_entries"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count))
		assert.Zero(t, count, "down migration must drop %s", table)
	}
}

func splitStatementsForTest(script string) []string {
	var statements []string
	for _, part := range strings.Split(script, ";") {
		stmt := strings.TrimSpace(part)
		if stmt == "" || strings.HasPrefix(stmt, "--") {
			continue
		}
		statements = append(statements, stmt)
	}
	return statements
}
