-- SCIM tenant-isolated batch sync: tenant -> batch -> entry three-level tables.
-- MySQL 8.0+ dialect.

CREATE TABLE IF NOT EXISTS scim_sync_tenants (
    id         VARCHAR(36) NOT NULL PRIMARY KEY,
    code       VARCHAR(191) NOT NULL UNIQUE,
    name       VARCHAR(255) NOT NULL DEFAULT '',
    status     VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS scim_sync_batches (
    id                  VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id           VARCHAR(36) NOT NULL,
    external_batch_id   VARCHAR(191) NULL,
    source              VARCHAR(64) NOT NULL DEFAULT 'scim-bulk',
    state               VARCHAR(16) NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'running', 'completed', 'partial', 'failed')),
    position            INT NOT NULL DEFAULT 0,
    total               INT NOT NULL DEFAULT 0,
    applied_count       INT NOT NULL DEFAULT 0,
    failed_count        INT NOT NULL DEFAULT 0,
    duplicate_count     INT NOT NULL DEFAULT 0,
    last_error_category VARCHAR(64) NOT NULL DEFAULT '',
    created_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    started_at          DATETIME(3) NULL,
    finished_at         DATETIME(3) NULL,
    UNIQUE KEY uq_scim_batches_tenant_ext (tenant_id, external_batch_id),
    CONSTRAINT fk_scim_batches_tenant FOREIGN KEY (tenant_id) REFERENCES scim_sync_tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_scim_batches_tenant ON scim_sync_batches(tenant_id, created_at);

CREATE TABLE IF NOT EXISTS scim_sync_entries (
    id                  VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id           VARCHAR(36) NOT NULL,
    batch_id            VARCHAR(36) NOT NULL,
    seq                 INT NOT NULL,
    dedup_key           VARCHAR(512) NOT NULL,
    resource_type       VARCHAR(32) NOT NULL DEFAULT 'User',
    payload             JSON NOT NULL,
    group_refs          JSON NOT NULL,
    status              VARCHAR(16) NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'applied', 'failed')),
    attempts            INT NOT NULL DEFAULT 0,
    failure_category    VARCHAR(64) NOT NULL DEFAULT '',
    failure_code        VARCHAR(128) NOT NULL DEFAULT '',
    failure_message     TEXT NOT NULL,
    applied_identity_id VARCHAR(36) NOT NULL DEFAULT '',
    created_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    last_attempt_at     DATETIME(3) NULL,
    UNIQUE KEY uq_scim_entries_batch_seq (batch_id, seq),
    UNIQUE KEY uq_scim_entries_tenant_batch_key (tenant_id, batch_id, dedup_key),
    CONSTRAINT fk_scim_entries_tenant FOREIGN KEY (tenant_id) REFERENCES scim_sync_tenants(id),
    CONSTRAINT fk_scim_entries_batch FOREIGN KEY (batch_id) REFERENCES scim_sync_batches(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_scim_entries_batch_seq ON scim_sync_entries(batch_id, seq);
CREATE INDEX idx_scim_entries_tenant_key ON scim_sync_entries(tenant_id, dedup_key(191));
CREATE INDEX idx_scim_entries_status ON scim_sync_entries(status);
