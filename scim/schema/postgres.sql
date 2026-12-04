-- SCIM tenant-isolated batch sync: tenant -> batch -> entry three-level tables.
-- PostgreSQL dialect.

CREATE TABLE IF NOT EXISTS scim_sync_tenants (
    id         VARCHAR(36) PRIMARY KEY,
    code       VARCHAR(191) NOT NULL UNIQUE,
    name       VARCHAR(255) NOT NULL DEFAULT '',
    status     VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scim_sync_batches (
    id                  VARCHAR(36) PRIMARY KEY,
    tenant_id           VARCHAR(36) NOT NULL REFERENCES scim_sync_tenants(id),
    external_batch_id   VARCHAR(191),
    source              VARCHAR(64) NOT NULL DEFAULT 'scim-bulk',
    state               VARCHAR(16) NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'running', 'completed', 'partial', 'failed')),
    position            INTEGER NOT NULL DEFAULT 0,
    total               INTEGER NOT NULL DEFAULT 0,
    applied_count       INTEGER NOT NULL DEFAULT 0,
    failed_count        INTEGER NOT NULL DEFAULT 0,
    duplicate_count     INTEGER NOT NULL DEFAULT 0,
    last_error_category VARCHAR(64) NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    UNIQUE (tenant_id, external_batch_id)
);

CREATE INDEX IF NOT EXISTS idx_scim_batches_tenant ON scim_sync_batches(tenant_id, created_at);

CREATE TABLE IF NOT EXISTS scim_sync_entries (
    id                  VARCHAR(36) PRIMARY KEY,
    tenant_id           VARCHAR(36) NOT NULL REFERENCES scim_sync_tenants(id),
    batch_id            VARCHAR(36) NOT NULL REFERENCES scim_sync_batches(id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    dedup_key           VARCHAR(512) NOT NULL,
    resource_type       VARCHAR(32) NOT NULL DEFAULT 'User',
    payload             JSONB NOT NULL DEFAULT '{}'::jsonb,
    group_refs          JSONB NOT NULL DEFAULT '[]'::jsonb,
    status              VARCHAR(16) NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'applied', 'failed')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    failure_category    VARCHAR(64) NOT NULL DEFAULT '',
    failure_code        VARCHAR(128) NOT NULL DEFAULT '',
    failure_message     TEXT NOT NULL DEFAULT '',
    applied_identity_id VARCHAR(36) NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_attempt_at     TIMESTAMPTZ,
    UNIQUE (batch_id, seq),
    UNIQUE (tenant_id, batch_id, dedup_key)
);

CREATE INDEX IF NOT EXISTS idx_scim_entries_batch_seq ON scim_sync_entries(batch_id, seq);
CREATE INDEX IF NOT EXISTS idx_scim_entries_tenant_key ON scim_sync_entries(tenant_id, dedup_key);
CREATE INDEX IF NOT EXISTS idx_scim_entries_status ON scim_sync_entries(status);
