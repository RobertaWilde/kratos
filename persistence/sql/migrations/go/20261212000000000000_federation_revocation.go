package gomigrations

import (
	"github.com/pkg/errors"

	"github.com/ory/pop/v6"
	"github.com/ory/x/popx"
)

var federationRevocationMigrations = []popx.Migration{
	{
		Version:    "20261212000000000000",
		Path:       path(),
		Name:       "Create federated logout revocation tables",
		Direction:  "up",
		Type:       "go",
		DBType:     "all",
		Autocommit: true,
		Runner: func(_ popx.Migration, c *pop.Connection) error {
			statements := federationRevocationDDL(c.Dialect.Name())
			for _, statement := range statements {
				if _, err := c.Store.Exec(statement); err != nil {
					return errors.WithStack(err)
				}
			}
			return nil
		},
	},
	{
		Version:    "20261212000000000000",
		Path:       path(),
		Name:       "Drop federated logout revocation tables",
		Direction:  "down",
		Type:       "go",
		DBType:     "all",
		Autocommit: true,
		Runner: func(_ popx.Migration, c *pop.Connection) error {
			for _, statement := range []string{
				"DROP TABLE IF EXISTS federation_revocation_receipts",
				"DROP TABLE IF EXISTS federation_revocation_deliveries",
				"DROP TABLE IF EXISTS federation_revocation_events",
				"DROP TABLE IF EXISTS federation_revocation_watermarks",
			} {
				if _, err := c.Store.Exec(statement); err != nil {
					return errors.WithStack(err)
				}
			}
			return nil
		},
	},
}

func federationRevocationDDL(dialect string) []string {
	uuidType := "UUID"
	timeType := "TIMESTAMP"
	lastErrorType := "TEXT NOT NULL DEFAULT ''"
	if dialect == "sqlite3" {
		uuidType = "CHAR(36)"
		timeType = "TIMESTAMP"
	}
	if dialect == "mysql" || dialect == "mariadb" {
		uuidType = "CHAR(36)"
		timeType = "DATETIME(6)"
		lastErrorType = "TEXT NOT NULL"
	}

	return []string{
		`CREATE TABLE federation_revocation_watermarks (
			nid ` + uuidType + ` NOT NULL,
			identity_id ` + uuidType + ` NOT NULL,
			epoch BIGINT NOT NULL,
			event_id VARCHAR(36) NOT NULL,
			revoked_at ` + timeType + ` NOT NULL,
			updated_at ` + timeType + ` NOT NULL,
			PRIMARY KEY (nid, identity_id)
		)`,
		`CREATE TABLE federation_revocation_events (
			id VARCHAR(36) NOT NULL PRIMARY KEY,
			nid ` + uuidType + ` NOT NULL,
			idempotency_key VARCHAR(255) NOT NULL,
			identity_id ` + uuidType + ` NOT NULL,
			federation_id VARCHAR(128) NOT NULL DEFAULT '',
			subject VARCHAR(255) NOT NULL DEFAULT '',
			epoch BIGINT NOT NULL,
			reason VARCHAR(64) NOT NULL,
			origin_domain VARCHAR(255) NOT NULL DEFAULT '',
			issued_at ` + timeType + ` NOT NULL,
			expires_at ` + timeType + ` NOT NULL,
			created_at ` + timeType + ` NOT NULL
		)`,
		`CREATE UNIQUE INDEX federation_revocation_events_nid_key_uq
			ON federation_revocation_events (nid, idempotency_key)`,
		`CREATE UNIQUE INDEX federation_revocation_events_nid_identity_epoch_uq
			ON federation_revocation_events (nid, identity_id, epoch)`,
		`CREATE INDEX federation_revocation_events_nid_identity_issued_idx
			ON federation_revocation_events (nid, identity_id, issued_at)`,
		`CREATE TABLE federation_revocation_deliveries (
			id VARCHAR(36) NOT NULL PRIMARY KEY,
			nid ` + uuidType + ` NOT NULL,
			event_id VARCHAR(36) NOT NULL,
			target_key VARCHAR(128) NOT NULL,
			endpoint VARCHAR(1024) NOT NULL,
			status VARCHAR(16) NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_at ` + timeType + ` NOT NULL,
			last_error ` + lastErrorType + `,
			created_at ` + timeType + ` NOT NULL,
			updated_at ` + timeType + ` NOT NULL,
			delivered_at ` + timeType + ` NULL
		)`,
		`CREATE UNIQUE INDEX federation_revocation_deliveries_event_target_uq
			ON federation_revocation_deliveries (nid, event_id, target_key)`,
		`CREATE INDEX federation_revocation_deliveries_due_idx
			ON federation_revocation_deliveries (status, next_attempt_at)`,
		`CREATE TABLE federation_revocation_receipts (
			event_id VARCHAR(36) NOT NULL PRIMARY KEY,
			nid ` + uuidType + ` NOT NULL,
			source_domain VARCHAR(255) NOT NULL DEFAULT '',
			identity_id ` + uuidType + ` NOT NULL,
			epoch BIGINT NOT NULL,
			received_at ` + timeType + ` NOT NULL
		)`,
	}
}
