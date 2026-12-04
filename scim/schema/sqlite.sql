-- SCIM tenant-isolated batch sync: tenant -> batch -> entry three-level tables.
-- SQLite dialect (used by scim.SQLStore tests and standalone sqlite deployments).

CREATE TABLE IF NOT EXISTS scim_sync_tenants (
    id         TEXT PRIMARY KEY,
    code       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scim_sync_batches (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL REFERENCES scim_sync_tenants(id),
    external_batch_id   TEXT,
    source              TEXT NOT NULL DEFAULT 'scim-bulk',
    state               TEXT NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'running', 'completed', 'partial', 'failed')),
    position            INTEGER NOT NULL DEFAULT 0,
    total               INTEGER NOT NULL DEFAULT 0,
    applied_count       INTEGER NOT NULL DEFAULT 0,
    failed_count        INTEGER NOT NULL DEFAULT 0,
    duplicate_count     INTEGER NOT NULL DEFAULT 0,
    last_error_category TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at          TIMESTAMP,
    finished_at         TIMESTAMP,
    UNIQUE (tenant_id, external_batch_id)
);

CREATE INDEX IF NOT EXISTS idx_scim_batches_tenant ON scim_sync_batches(tenant_id, created_at);

CREATE TABLE IF NOT EXISTS scim_sync_entries (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL REFERENCES scim_sync_tenants(id),
    batch_id            TEXT NOT NULL REFERENCES scim_sync_batches(id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    dedup_key           TEXT NOT NULL,
    resource_type       TEXT NOT NULL DEFAULT 'User',
    payload             TEXT NOT NULL DEFAULT '{}',
    group_refs          TEXT NOT NULL DEFAULT '[]',
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'applied', 'failed')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    failure_category    TEXT NOT NULL DEFAULT '',
    failure_code        TEXT NOT NULL DEFAULT '',
    failure_message     TEXT NOT NULL DEFAULT '',
    applied_identity_id TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_attempt_at     TIMESTAMP,
    UNIQUE (batch_id, seq),
    UNIQUE (tenant_id, batch_id, dedup_key)
);

CREATE INDEX IF NOT EXISTS idx_scim_entries_batch_seq ON scim_sync_entries(batch_id, seq);
CREATE INDEX IF NOT EXISTS idx_scim_entries_tenant_key ON scim_sync_entries(tenant_id, dedup_key);
CREATE INDEX IF NOT EXISTS idx_scim_entries_status ON scim_sync_entries(status);
