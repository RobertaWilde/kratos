package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gofrs/uuid"

	"github.com/ory/kratos/federation"
	"github.com/ory/pop/v6"
)

type connectionProvider interface {
	GetConnection(ctx context.Context) *pop.Connection
	Transaction(ctx context.Context, callback func(context.Context, *pop.Connection) error) error
	NetworkID(ctx context.Context) uuid.UUID
}

type Store struct {
	db connectionProvider
}

func New(db connectionProvider) *Store {
	return &Store{db: db}
}

var (
	_ federation.Backend = (*Store)(nil)
	_ federation.Tx      = (*Store)(nil)
)

func (s *Store) connection(ctx context.Context) *pop.Connection {
	return s.db.GetConnection(ctx)
}

func (s *Store) WithTx(ctx context.Context, fn func(context.Context, federation.Tx) error) error {
	return s.db.Transaction(ctx, func(ctx context.Context, _ *pop.Connection) error {
		return fn(ctx, s)
	})
}

type eventRow struct {
	ID             string    `db:"id"`
	NID            uuid.UUID `db:"nid"`
	IdempotencyKey string    `db:"idempotency_key"`
	IdentityID     uuid.UUID `db:"identity_id"`
	FederationID   string    `db:"federation_id"`
	Subject        string    `db:"subject"`
	Epoch          int64     `db:"epoch"`
	Reason         string    `db:"reason"`
	OriginDomain   string    `db:"origin_domain"`
	IssuedAt       time.Time `db:"issued_at"`
	ExpiresAt      time.Time `db:"expires_at"`
	CreatedAt      time.Time `db:"created_at"`
}

func (r eventRow) toEvent() federation.Event {
	return federation.Event{
		Protocol:       federation.ProtocolVersion,
		ID:             r.ID,
		IdempotencyKey: r.IdempotencyKey,
		NetworkID:      r.NID,
		IdentityID:     r.IdentityID,
		FederationID:   r.FederationID,
		Subject:        r.Subject,
		Epoch:          uint64(r.Epoch),
		Reason:         federation.Reason(r.Reason),
		OriginDomain:   r.OriginDomain,
		IssuedAt:       r.IssuedAt,
		ExpiresAt:      r.ExpiresAt,
	}
}

func (s *Store) AdvanceWatermark(ctx context.Context, networkID, identityID uuid.UUID, eventID string, now time.Time) (federation.Watermark, error) {
	return s.upsertWatermark(ctx, networkID, identityID, eventID, 0, now, true)
}

func (s *Store) applyWatermark(ctx context.Context, event federation.Event) (federation.Watermark, error) {
	return s.upsertWatermark(ctx, event.NetworkID, event.IdentityID, event.ID, int64(event.Epoch), event.IssuedAt, false)
}

func (s *Store) upsertWatermark(ctx context.Context, networkID, identityID uuid.UUID, eventID string, epoch int64, revokedAt time.Time, increment bool) (federation.Watermark, error) {
	conn := s.connection(ctx)
	dialect := conn.Dialect.Name()

	if dialect == "mysql" || dialect == "mariadb" {
		var query string
		var args []any
		if increment {
			query = `INSERT INTO federation_revocation_watermarks
				(nid, identity_id, epoch, event_id, revoked_at, updated_at)
				VALUES (?, ?, 1, ?, ?, ?)
				ON DUPLICATE KEY UPDATE
					epoch = epoch + 1,
					event_id = VALUES(event_id),
					revoked_at = VALUES(revoked_at),
					updated_at = VALUES(updated_at)`
			args = []any{networkID, identityID, eventID, revokedAt, revokedAt}
		} else {
			query = `INSERT INTO federation_revocation_watermarks
				(nid, identity_id, epoch, event_id, revoked_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?)
				ON DUPLICATE KEY UPDATE
					epoch = VALUES(epoch),
					event_id = VALUES(event_id),
					revoked_at = VALUES(revoked_at),
					updated_at = VALUES(updated_at)`
			args = []any{networkID, identityID, epoch, eventID, revokedAt, revokedAt}
		}
		if err := conn.RawQuery(query, args...).Exec(); err != nil {
			return federation.Watermark{}, err
		}
	} else {
		var query string
		var args []any
		if increment {
			query = `INSERT INTO federation_revocation_watermarks
				(nid, identity_id, epoch, event_id, revoked_at, updated_at)
				VALUES (?, ?, 1, ?, ?, ?)
				ON CONFLICT (nid, identity_id) DO UPDATE SET
					epoch = federation_revocation_watermarks.epoch + 1,
					event_id = EXCLUDED.event_id,
					revoked_at = EXCLUDED.revoked_at,
					updated_at = EXCLUDED.updated_at`
			args = []any{networkID, identityID, eventID, revokedAt, revokedAt}
		} else {
			query = `INSERT INTO federation_revocation_watermarks
				(nid, identity_id, epoch, event_id, revoked_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT (nid, identity_id) DO UPDATE SET
					epoch = EXCLUDED.epoch,
					event_id = EXCLUDED.event_id,
					revoked_at = EXCLUDED.revoked_at,
					updated_at = EXCLUDED.updated_at`
			args = []any{networkID, identityID, epoch, eventID, revokedAt, revokedAt}
		}
		if err := conn.RawQuery(query, args...).Exec(); err != nil {
			return federation.Watermark{}, err
		}
	}

	return s.getWatermark(ctx, networkID, identityID)
}

func (s *Store) getWatermark(ctx context.Context, networkID, identityID uuid.UUID) (federation.Watermark, error) {
	var watermark federation.Watermark
	err := s.connection(ctx).RawQuery(`
		SELECT nid, identity_id, epoch, event_id, revoked_at
		FROM federation_revocation_watermarks
		WHERE nid = ? AND identity_id = ?`, networkID, identityID).First(&watermark)
	if err != nil {
		return federation.Watermark{}, err
	}
	return watermark, nil
}

func (s *Store) PutEvent(ctx context.Context, event federation.Event) error {
	return s.connection(ctx).RawQuery(`
		INSERT INTO federation_revocation_events
			(id, nid, idempotency_key, identity_id, federation_id, subject, epoch,
			 reason, origin_domain, issued_at, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ID, event.NetworkID, event.IdempotencyKey, event.IdentityID, event.FederationID,
		event.Subject, int64(event.Epoch), string(event.Reason), event.OriginDomain,
		event.IssuedAt, event.ExpiresAt, event.IssuedAt,
	).Exec()
}

func (s *Store) PutDeliveries(ctx context.Context, deliveries []federation.Delivery) error {
	networkID := s.db.NetworkID(ctx)
	for _, delivery := range deliveries {
		err := s.connection(ctx).RawQuery(`
			INSERT INTO federation_revocation_deliveries
				(id, nid, event_id, target_key, endpoint, status, attempts, next_attempt_at,
				 last_error, created_at, updated_at, delivered_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			delivery.ID, networkID, delivery.EventID, delivery.TargetKey, delivery.Endpoint,
			string(delivery.Status), delivery.Attempts, delivery.NextAttemptAt, delivery.LastError,
			delivery.CreatedAt, delivery.UpdatedAt, delivery.DeliveredAt,
		).Exec()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ApplyEvent(ctx context.Context, event federation.Event) (federation.ApplyOutcome, error) {
	conn := s.connection(ctx)
	var receipt federation.Receipt
	err := conn.RawQuery(`
		SELECT event_id, nid, source_domain, identity_id, epoch, received_at
		FROM federation_revocation_receipts WHERE event_id = ?`, event.ID).First(&receipt)
	if err == nil {
		return federation.ApplyOutcome{EventID: event.ID, Duplicate: true, Epoch: event.Epoch}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return federation.ApplyOutcome{}, err
	}

	watermark, err := s.getWatermark(ctx, event.NetworkID, event.IdentityID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return federation.ApplyOutcome{}, err
	}
	if err == nil && watermark.Epoch >= event.Epoch {
		if err := s.insertReceipt(ctx, event); err != nil {
			return federation.ApplyOutcome{}, err
		}
		return federation.ApplyOutcome{EventID: event.ID, Stale: true, Epoch: watermark.Epoch}, nil
	}

	if _, err := s.applyWatermark(ctx, event); err != nil {
		return federation.ApplyOutcome{}, err
	}
	if err := s.insertReceipt(ctx, event); err != nil {
		return federation.ApplyOutcome{}, err
	}
	return federation.ApplyOutcome{EventID: event.ID, Epoch: event.Epoch}, nil
}

func (s *Store) insertReceipt(ctx context.Context, event federation.Event) error {
	return s.connection(ctx).RawQuery(`
		INSERT INTO federation_revocation_receipts
			(event_id, nid, source_domain, identity_id, epoch, received_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		event.ID, event.NetworkID, event.OriginDomain, event.IdentityID, int64(event.Epoch), event.IssuedAt,
	).Exec()
}

func (s *Store) FindEventByIdempotencyKey(ctx context.Context, networkID uuid.UUID, key string) (federation.Event, bool, error) {
	var row eventRow
	err := s.connection(ctx).RawQuery(`
		SELECT id, nid, idempotency_key, identity_id, federation_id, subject, epoch,
		       reason, origin_domain, issued_at, expires_at, created_at
		FROM federation_revocation_events
		WHERE nid = ? AND idempotency_key = ?`, networkID, key).First(&row)
	if errors.Is(err, sql.ErrNoRows) {
		return federation.Event{}, false, nil
	}
	if err != nil {
		return federation.Event{}, false, err
	}
	return row.toEvent(), true, nil
}

func (s *Store) DueDeliveries(ctx context.Context, now time.Time, limit int) ([]federation.Delivery, error) {
	networkID := s.db.NetworkID(ctx)
	var deliveries []federation.Delivery
	err := s.connection(ctx).RawQuery(`
		SELECT id, event_id, target_key, endpoint, status, attempts, next_attempt_at,
		       last_error, created_at, updated_at, delivered_at
		FROM federation_revocation_deliveries
		WHERE nid = ? AND status IN ('pending', 'retrying') AND next_attempt_at <= ?
		ORDER BY next_attempt_at ASC, created_at ASC
		LIMIT ?`, networkID, now, limit).All(&deliveries)
	if err != nil {
		return nil, err
	}
	return deliveries, nil
}

func (s *Store) ClaimDelivery(ctx context.Context, id uuid.UUID, now time.Time) (federation.Delivery, bool, error) {
	count, err := s.connection(ctx).RawQuery(`
		UPDATE federation_revocation_deliveries
		SET status = 'sending', attempts = attempts + 1, updated_at = ?
		WHERE id = ? AND status IN ('pending', 'retrying')`, now, id).ExecWithCount()
	if err != nil {
		return federation.Delivery{}, false, err
	}
	if count == 0 {
		return federation.Delivery{}, false, nil
	}
	return s.GetDelivery(ctx, id)
}

func (s *Store) GetDelivery(ctx context.Context, id uuid.UUID) (federation.Delivery, bool, error) {
	var delivery federation.Delivery
	err := s.connection(ctx).RawQuery(`
		SELECT id, event_id, target_key, endpoint, status, attempts, next_attempt_at,
		       last_error, created_at, updated_at, delivered_at
		FROM federation_revocation_deliveries WHERE id = ?`, id).First(&delivery)
	if errors.Is(err, sql.ErrNoRows) {
		return federation.Delivery{}, false, nil
	}
	if err != nil {
		return federation.Delivery{}, false, err
	}
	return delivery, true, nil
}

func (s *Store) MarkDeliveryDelivered(ctx context.Context, id uuid.UUID, at time.Time) error {
	return s.connection(ctx).RawQuery(`
		UPDATE federation_revocation_deliveries
		SET status = 'delivered', delivered_at = ?, next_attempt_at = ?, last_error = '', updated_at = ?
		WHERE id = ?`, at, at, at, id).Exec()
}

func (s *Store) MarkDeliveryRetry(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, lastError string, now time.Time) error {
	return s.connection(ctx).RawQuery(`
		UPDATE federation_revocation_deliveries
		SET status = 'retrying', attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ?
		WHERE id = ?`, attempts, nextAttemptAt, lastError, now, id).Exec()
}

func (s *Store) GetEvent(ctx context.Context, eventID string) (federation.Event, error) {
	var row eventRow
	err := s.connection(ctx).RawQuery(`
		SELECT id, nid, idempotency_key, identity_id, federation_id, subject, epoch,
		       reason, origin_domain, issued_at, expires_at, created_at
		FROM federation_revocation_events WHERE id = ?`, eventID).First(&row)
	if err != nil {
		return federation.Event{}, err
	}
	return row.toEvent(), nil
}

func (s *Store) ReconcileEvents(ctx context.Context, since time.Time, limit int) ([]federation.Event, error) {
	var rows []eventRow
	err := s.connection(ctx).RawQuery(`
		SELECT id, nid, idempotency_key, identity_id, federation_id, subject, epoch,
		       reason, origin_domain, issued_at, expires_at, created_at
		FROM federation_revocation_events
		WHERE issued_at >= ?
		ORDER BY issued_at ASC
		LIMIT ?`, since, limit).All(&rows)
	if err != nil {
		return nil, err
	}
	events := make([]federation.Event, 0, len(rows))
	for _, row := range rows {
		events = append(events, row.toEvent())
	}
	return events, nil
}

func (s *Store) EnsureDeliveries(ctx context.Context, eventID string, targets []federation.Target, now time.Time) (int, error) {
	networkID := s.db.NetworkID(ctx)
	added := 0
	for _, target := range targets {
		var existingID string
		err := s.connection(ctx).RawQuery(`
			SELECT id FROM federation_revocation_deliveries
			WHERE nid = ? AND event_id = ? AND target_key = ?`, networkID, eventID, target.Key).First(&existingID)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return added, err
		}
		delivery := federation.Delivery{
			ID:            uuid.Must(uuid.NewV4()),
			EventID:       eventID,
			TargetKey:     target.Key,
			Endpoint:      target.Endpoint,
			Status:        federation.DeliveryPending,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := s.PutDeliveries(ctx, []federation.Delivery{delivery}); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

func (s *Store) RecoverStaleClaims(ctx context.Context, staleBefore, now time.Time) (int, error) {
	count, err := s.connection(ctx).RawQuery(`
		UPDATE federation_revocation_deliveries
		SET status = 'pending', next_attempt_at = ?, updated_at = ?
		WHERE status = 'sending' AND updated_at < ?`, now, now, staleBefore).ExecWithCount()
	if err != nil {
		return 0, err
	}
	return count, nil
}

type statusCount struct {
	Status string `db:"status"`
	Count  int    `db:"count"`
}

func (s *Store) DeliveryStats(ctx context.Context) (federation.DeliveryStats, error) {
	var rows []statusCount
	if err := s.connection(ctx).RawQuery(`
		SELECT status, COUNT(*) AS count
		FROM federation_revocation_deliveries
		GROUP BY status`).All(&rows); err != nil {
		return federation.DeliveryStats{}, err
	}
	var stats federation.DeliveryStats
	for _, row := range rows {
		switch federation.DeliveryStatus(row.Status) {
		case federation.DeliveryPending:
			stats.Pending += row.Count
		case federation.DeliverySending:
			stats.Sending += row.Count
		case federation.DeliveryRetrying:
			stats.Retrying += row.Count
		case federation.DeliveryDelivered:
			stats.Delivered += row.Count
		}
	}
	return stats, nil
}
