package federation

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/gofrs/uuid"
)

type memoryKey struct {
	networkID  uuid.UUID
	identityID uuid.UUID
}

type MemoryBackend struct {
	mu           sync.Mutex
	watermarks   map[memoryKey]Watermark
	events       map[string]Event
	idempotency  map[string]string
	deliveries   map[uuid.UUID]Delivery
	deliveryKeys map[string]uuid.UUID
	receipts     map[string]Receipt
}

func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		watermarks:   make(map[memoryKey]Watermark),
		events:       make(map[string]Event),
		idempotency:  make(map[string]string),
		deliveries:   make(map[uuid.UUID]Delivery),
		deliveryKeys: make(map[string]uuid.UUID),
		receipts:     make(map[string]Receipt),
	}
}

func (b *MemoryBackend) WithTx(ctx context.Context, fn func(context.Context, Tx) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := &memoryTx{backend: b}
	return fn(ctx, tx)
}

type memoryTx struct {
	backend *MemoryBackend
}

func (tx *memoryTx) AdvanceWatermark(_ context.Context, networkID, identityID uuid.UUID, eventID string, now time.Time) (Watermark, error) {
	key := memoryKey{networkID: networkID, identityID: identityID}
	watermark := tx.backend.watermarks[key]
	watermark.NetworkID = networkID
	watermark.IdentityID = identityID
	watermark.Epoch++
	watermark.EventID = eventID
	watermark.RevokedAt = now.UTC()
	tx.backend.watermarks[key] = watermark
	return watermark, nil
}

func (tx *memoryTx) PutEvent(_ context.Context, event Event) error {
	idempotencyKey := event.NetworkID.String() + "\x00" + event.IdempotencyKey
	if existingID, ok := tx.backend.idempotency[idempotencyKey]; ok && existingID != event.ID {
		return ErrIdempotencyConflict
	}
	if existing, ok := tx.backend.events[event.ID]; ok && existing.IdempotencyKey != event.IdempotencyKey {
		return ErrIdempotencyConflict
	}
	tx.backend.events[event.ID] = event
	tx.backend.idempotency[idempotencyKey] = event.ID
	return nil
}

func (tx *memoryTx) PutDeliveries(_ context.Context, deliveries []Delivery) error {
	for _, delivery := range deliveries {
		key := delivery.EventID + "\x00" + delivery.TargetKey
		if existingID, ok := tx.backend.deliveryKeys[key]; ok {
			if existing := tx.backend.deliveries[existingID]; existing.Status == DeliveryDelivered {
				continue
			}
			delivery.ID = existingID
		}
		if delivery.ID.IsNil() {
			delivery.ID = uuid.Must(uuid.NewV4())
		}
		tx.backend.deliveries[delivery.ID] = delivery
		tx.backend.deliveryKeys[key] = delivery.ID
	}
	return nil
}

func (tx *memoryTx) ApplyEvent(_ context.Context, event Event) (ApplyOutcome, error) {
	if _, ok := tx.backend.receipts[event.ID]; ok {
		return ApplyOutcome{EventID: event.ID, Duplicate: true, Epoch: event.Epoch}, nil
	}
	key := memoryKey{networkID: event.NetworkID, identityID: event.IdentityID}
	watermark := tx.backend.watermarks[key]
	if watermark.Epoch >= event.Epoch {
		tx.backend.receipts[event.ID] = Receipt{
			EventID: event.ID, NetworkID: event.NetworkID, SourceDomain: event.OriginDomain,
			IdentityID: event.IdentityID, Epoch: event.Epoch, ReceivedAt: event.IssuedAt,
		}
		return ApplyOutcome{EventID: event.ID, Stale: true, Epoch: watermark.Epoch}, nil
	}
	tx.backend.watermarks[key] = Watermark{
		NetworkID: event.NetworkID, IdentityID: event.IdentityID, Epoch: event.Epoch,
		EventID: event.ID, RevokedAt: event.IssuedAt,
	}
	tx.backend.events[event.ID] = event
	tx.backend.receipts[event.ID] = Receipt{
		EventID: event.ID, NetworkID: event.NetworkID, SourceDomain: event.OriginDomain,
		IdentityID: event.IdentityID, Epoch: event.Epoch, ReceivedAt: event.IssuedAt,
	}
	return ApplyOutcome{EventID: event.ID, Epoch: event.Epoch}, nil
}

func (b *MemoryBackend) FindEventByIdempotencyKey(_ context.Context, networkID uuid.UUID, key string) (Event, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	eventID, ok := b.idempotency[networkID.String()+"\x00"+key]
	if !ok {
		return Event{}, false, nil
	}
	event, ok := b.events[eventID]
	return event, ok, nil
}

func (b *MemoryBackend) DueDeliveries(_ context.Context, now time.Time, limit int) ([]Delivery, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	result := make([]Delivery, 0)
	for _, delivery := range b.deliveries {
		if delivery.Status == DeliveryDelivered || delivery.Status == DeliverySending {
			continue
		}
		if delivery.NextAttemptAt.After(now) {
			continue
		}
		result = append(result, delivery)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].NextAttemptAt.Equal(result[j].NextAttemptAt) {
			return result[i].CreatedAt.Before(result[j].CreatedAt)
		}
		return result[i].NextAttemptAt.Before(result[j].NextAttemptAt)
	})
	if limit > 0 && len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

func (b *MemoryBackend) ClaimDelivery(_ context.Context, id uuid.UUID, now time.Time) (Delivery, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delivery, ok := b.deliveries[id]
	if !ok || delivery.Status == DeliveryDelivered {
		return Delivery{}, false, nil
	}
	delivery.Status = DeliverySending
	delivery.Attempts++
	delivery.UpdatedAt = now.UTC()
	b.deliveries[id] = delivery
	return delivery, true, nil
}

func (b *MemoryBackend) MarkDeliveryDelivered(_ context.Context, id uuid.UUID, at time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delivery, ok := b.deliveries[id]
	if !ok {
		return ErrUnknownTarget
	}
	at = at.UTC()
	delivery.Status = DeliveryDelivered
	delivery.DeliveredAt = &at
	delivery.NextAttemptAt = at
	delivery.LastError = ""
	delivery.UpdatedAt = at
	b.deliveries[id] = delivery
	return nil
}

func (b *MemoryBackend) MarkDeliveryRetry(_ context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, lastError string, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delivery, ok := b.deliveries[id]
	if !ok {
		return ErrUnknownTarget
	}
	delivery.Status = DeliveryRetrying
	delivery.Attempts = attempts
	delivery.NextAttemptAt = nextAttemptAt.UTC()
	delivery.LastError = lastError
	delivery.UpdatedAt = now.UTC()
	b.deliveries[id] = delivery
	return nil
}

func (b *MemoryBackend) GetEvent(_ context.Context, eventID string) (Event, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	event, ok := b.events[eventID]
	if !ok {
		return Event{}, ErrEventNotFound
	}
	return event, nil
}

func (b *MemoryBackend) ReconcileEvents(_ context.Context, since time.Time, limit int) ([]Event, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	result := make([]Event, 0)
	for _, event := range b.events {
		if event.IssuedAt.After(since) || event.IssuedAt.Equal(since) {
			result = append(result, event)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].IssuedAt.Before(result[j].IssuedAt) })
	if limit > 0 && len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

func (b *MemoryBackend) EnsureDeliveries(_ context.Context, eventID string, targets []Target, now time.Time) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	added := 0
	for _, target := range targets {
		key := eventID + "\x00" + target.Key
		if _, ok := b.deliveryKeys[key]; ok {
			continue
		}
		delivery := Delivery{
			ID: uuid.Must(uuid.NewV4()), EventID: eventID, TargetKey: target.Key, Endpoint: target.Endpoint,
			Status: DeliveryPending, NextAttemptAt: now.UTC(), CreatedAt: now.UTC(), UpdatedAt: now.UTC(),
		}
		b.deliveries[delivery.ID] = delivery
		b.deliveryKeys[key] = delivery.ID
		added++
	}
	return added, nil
}

func (b *MemoryBackend) RecoverStaleClaims(_ context.Context, staleBefore, now time.Time) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	recovered := 0
	for id, delivery := range b.deliveries {
		if delivery.Status != DeliverySending || delivery.UpdatedAt.After(staleBefore) {
			continue
		}
		delivery.Status = DeliveryPending
		delivery.NextAttemptAt = now.UTC()
		delivery.UpdatedAt = now.UTC()
		b.deliveries[id] = delivery
		recovered++
	}
	return recovered, nil
}

func (b *MemoryBackend) DeliveryStats(_ context.Context) (DeliveryStats, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var stats DeliveryStats
	for _, delivery := range b.deliveries {
		switch delivery.Status {
		case DeliveryPending:
			stats.Pending++
		case DeliverySending:
			stats.Sending++
		case DeliveryRetrying:
			stats.Retrying++
		case DeliveryDelivered:
			stats.Delivered++
		}
	}
	return stats, nil
}

func (b *MemoryBackend) Watermark(networkID, identityID uuid.UUID) (Watermark, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	watermark, ok := b.watermarks[memoryKey{networkID: networkID, identityID: identityID}]
	return watermark, ok
}
