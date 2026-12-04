-- SCIM tenant-isolated batch sync: tenant -> batch -> entry three-level tables.
-- CockroachDB dialect (PostgreSQL wire compatible).

CREATE TABLE IF NOT EXISTS scim_sync_tenants (
    id         UUID PRIMARY KEY,
    code       STRING NOT NULL UNIQUE,
    name       STRING NOT NULL DEFAULT '',
    status     STRING NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scim_sync_batches (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES scim_sync_tenants(id),
    external_batch_id   STRING,
    source              STRING NOT NULL DEFAULT 'scim-bulk',
    state               STRING NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'running', 'completed', 'partial', 'failed')),
    position            INT NOT NULL DEFAULT 0,
    total               INT NOT NULL DEFAULT 0,
    applied_count       INT NOT NULL DEFAULT 0,
    failed_count        INT NOT NULL DEFAULT 0,
    duplicate_count     INT NOT NULL DEFAULT 0,
    last_error_category STRING NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    UNIQUE (tenant_id, external_batch_id)
);

CREATE INDEX IF NOT EXISTS idx_scim_batches_tenant ON scim_sync_batches(tenant_id, created_at);

CREATE TABLE IF NOT EXISTS scim_sync_entries (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES scim_sync_tenants(id),
    batch_id            UUID NOT NULL REFERENCES scim_sync_batches(id) ON DELETE CASCADE,
    seq                 INT NOT NULL,
    dedup_key           STRING NOT NULL,
    resource_type       STRING NOT NULL DEFAULT 'User',
    payload             JSONB NOT NULL DEFAULT '{}'::jsonb,
    group_refs          JSONB NOT NULL DEFAULT '[]'::jsonb,
    status              STRING NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'applied', 'failed')),
    attempts            INT NOT NULL DEFAULT 0,
    failure_category    STRING NOT NULL DEFAULT '',
    failure_code        STRING NOT NULL DEFAULT '',
    failure_message     STRING NOT NULL DEFAULT '',
    applied_identity_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_attempt_at     TIMESTAMPTZ,
    UNIQUE (batch_id, seq),
    UNIQUE (tenant_id, batch_id, dedup_key)
);

CREATE INDEX IF NOT EXISTS idx_scim_entries_batch_seq ON scim_sync_entries(batch_id, seq);
CREATE INDEX IF NOT EXISTS idx_scim_entries_tenant_key ON scim_sync_entries(tenant_id, dedup_key);
CREATE INDEX IF NOT EXISTS idx_scim_entries_status ON scim_sync_entries(status);
