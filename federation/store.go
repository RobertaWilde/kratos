package federation

import (
	"context"
	"time"

	"github.com/gofrs/uuid"
)

type SessionRevoker interface {
	RevokeSessionsByIdentities(ctx context.Context, identityIDs []uuid.UUID) (int, error)
}

type Tx interface {
	AdvanceWatermark(ctx context.Context, networkID, identityID uuid.UUID, eventID string, now time.Time) (Watermark, error)
	PutEvent(ctx context.Context, event Event) error
	PutDeliveries(ctx context.Context, deliveries []Delivery) error
	ApplyEvent(ctx context.Context, event Event) (ApplyOutcome, error)
}

type Backend interface {
	WithTx(ctx context.Context, fn func(context.Context, Tx) error) error
	FindEventByIdempotencyKey(ctx context.Context, networkID uuid.UUID, key string) (Event, bool, error)
	DueDeliveries(ctx context.Context, now time.Time, limit int) ([]Delivery, error)
	ClaimDelivery(ctx context.Context, id uuid.UUID, now time.Time) (Delivery, bool, error)
	MarkDeliveryDelivered(ctx context.Context, id uuid.UUID, at time.Time) error
	MarkDeliveryRetry(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, lastError string, now time.Time) error
	GetEvent(ctx context.Context, eventID string) (Event, error)
	ReconcileEvents(ctx context.Context, since time.Time, limit int) ([]Event, error)
	EnsureDeliveries(ctx context.Context, eventID string, targets []Target, now time.Time) (int, error)
	RecoverStaleClaims(ctx context.Context, staleBefore, now time.Time) (int, error)
	DeliveryStats(ctx context.Context) (DeliveryStats, error)
}
