CREATE TABLE scim_sync_tenants (
    id         VARCHAR(36) NOT NULL PRIMARY KEY,
    code       VARCHAR(191) NOT NULL UNIQUE,
    name       VARCHAR(255) NOT NULL DEFAULT '',
    status     VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE scim_sync_batches (
    id                  VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id           VARCHAR(36) NOT NULL REFERENCES scim_sync_tenants(id),
    external_batch_id   VARCHAR(191) NULL,
    source              VARCHAR(64) NOT NULL DEFAULT 'scim-bulk',
    state               VARCHAR(16) NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'running', 'completed', 'partial', 'failed')),
    position            INTEGER NOT NULL DEFAULT 0,
    total               INTEGER NOT NULL DEFAULT 0,
    applied_count       INTEGER NOT NULL DEFAULT 0,
    failed_count        INTEGER NOT NULL DEFAULT 0,
    duplicate_count     INTEGER NOT NULL DEFAULT 0,
    last_error_category VARCHAR(64) NOT NULL DEFAULT '',
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at          TIMESTAMP NULL,
    finished_at         TIMESTAMP NULL,
    UNIQUE (tenant_id, external_batch_id)
);

CREATE INDEX idx_scim_batches_tenant ON scim_sync_batches(tenant_id, created_at);

CREATE TABLE scim_sync_entries (
    id                  VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id           VARCHAR(36) NOT NULL REFERENCES scim_sync_tenants(id),
    batch_id            VARCHAR(36) NOT NULL REFERENCES scim_sync_batches(id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    dedup_key           VARCHAR(512) NOT NULL,
    resource_type       VARCHAR(32) NOT NULL DEFAULT 'User',
    payload             TEXT NOT NULL,
    group_refs          TEXT NOT NULL,
    status              VARCHAR(16) NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'applied', 'failed')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    failure_category    VARCHAR(64) NOT NULL DEFAULT '',
    failure_code        VARCHAR(128) NOT NULL DEFAULT '',
    failure_message     TEXT NOT NULL,
    applied_identity_id VARCHAR(36) NOT NULL DEFAULT '',
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_attempt_at     TIMESTAMP NULL,
    UNIQUE (batch_id, seq),
    UNIQUE (tenant_id, batch_id, dedup_key)
);

CREATE INDEX idx_scim_entries_batch_seq ON scim_sync_entries(batch_id, seq);
CREATE INDEX idx_scim_entries_tenant_key ON scim_sync_entries(tenant_id, dedup_key);
CREATE INDEX idx_scim_entries_status ON scim_sync_entries(status);
