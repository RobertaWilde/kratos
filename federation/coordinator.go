package federation

import (
	"context"
	"fmt"
	"time"

	"github.com/gofrs/uuid"
)

type Coordinator struct {
	backend          Backend
	sessions         SessionRevoker
	identityResolver IdentityResolver
	policy           Policy
	signer           Signer
	verifier         Verifier
	targets          func(context.Context) []Target
	now              func() time.Time
}

type Option func(*Coordinator)

func WithPolicy(policy Policy) Option {
	return func(c *Coordinator) { c.policy = policy.withDefaults() }
}

func WithSigner(signer Signer) Option {
	return func(c *Coordinator) {
		c.signer = signer
		if c.verifier == nil {
			c.verifier = signer.(Verifier)
		}
	}
}

func WithVerifier(verifier Verifier) Option {
	return func(c *Coordinator) { c.verifier = verifier }
}

func WithTargets(targets func(context.Context) []Target) Option {
	return func(c *Coordinator) { c.targets = targets }
}

func WithClock(now func() time.Time) Option {
	return func(c *Coordinator) { c.now = now }
}

type IdentityResolver interface {
	ResolveIdentityIDs(ctx context.Context, event Event) ([]uuid.UUID, error)
}

func WithIdentityResolver(resolver IdentityResolver) Option {
	return func(c *Coordinator) { c.identityResolver = resolver }
}

func NewCoordinator(backend Backend, sessions SessionRevoker, opts ...Option) *Coordinator {
	c := &Coordinator{
		backend:  backend,
		sessions: sessions,
		policy:   DefaultPolicy(),
		now:      func() time.Time { return time.Now().UTC() },
		targets:  func(context.Context) []Target { return nil },
	}
	for _, opt := range opts {
		opt(c)
	}
	c.policy = c.policy.withDefaults()
	return c
}

func IdempotencyKeyForLogout(networkID, identityID, sessionID uuid.UUID) string {
	return fmt.Sprintf("logout:%s:%s:%s", networkID, identityID, sessionID)
}

func IdempotencyKeyForIdPSwitch(networkID, identityID uuid.UUID, federationID, providerGeneration string) string {
	return fmt.Sprintf("idp-switch:%s:%s:%s:%s", networkID, identityID, federationID, providerGeneration)
}

func (c *Coordinator) RevokeIdPSwitch(ctx context.Context, networkID, identityID uuid.UUID, federationID, providerGeneration, originDomain string) (*LogoutResult, error) {
	return c.Logout(ctx, LogoutRequest{
		NetworkID:      networkID,
		IdentityID:     identityID,
		Reason:         ReasonIdPSwitch,
		OriginDomain:   originDomain,
		FederationID:   federationID,
		IdempotencyKey: IdempotencyKeyForIdPSwitch(networkID, identityID, federationID, providerGeneration),
	})
}

func (c *Coordinator) Logout(ctx context.Context, request LogoutRequest) (*LogoutResult, error) {
	now := c.now().UTC()
	if request.IdentityID.IsNil() {
		return nil, fmt.Errorf("%w: identity id is required", ErrInvalidEvent)
	}
	if request.NetworkID.IsNil() {
		request.NetworkID = uuid.Nil
	}
	if request.Reason == "" {
		request.Reason = ReasonUserLogout
	}
	if request.OriginDomain == "" {
		request.OriginDomain = "local"
	}
	key := request.IdempotencyKey
	if key == "" && request.Reason == ReasonUserLogout && !request.SourceSessionID.IsNil() {
		key = IdempotencyKeyForLogout(request.NetworkID, request.IdentityID, request.SourceSessionID)
	}
	if key == "" {
		key = uuid.Must(uuid.NewV4()).String()
	}

	if existing, ok, err := c.backend.FindEventByIdempotencyKey(ctx, request.NetworkID, key); err != nil {
		return nil, err
	} else if ok {
		return &LogoutResult{Event: existing, Replayed: true}, nil
	}

	eventID := uuid.NewV5(uuid.NamespaceURL, key)
	event := Event{
		Protocol:       ProtocolVersion,
		ID:             eventID.String(),
		IdempotencyKey: key,
		NetworkID:      request.NetworkID,
		IdentityID:     request.IdentityID,
		FederationID:   request.FederationID,
		Subject:        request.Subject,
		Reason:         request.Reason,
		OriginDomain:   request.OriginDomain,
		IssuedAt:       now,
		ExpiresAt:      now.Add(c.policy.Retention),
	}
	if err := event.validateForIssue(now); err != nil {
		return nil, err
	}

	targets := c.targets(ctx)
	for _, target := range targets {
		if err := target.Validate(); err != nil {
			return nil, err
		}
	}

	result := &LogoutResult{}
	err := c.backend.WithTx(ctx, func(ctx context.Context, tx Tx) error {
		watermark, err := tx.AdvanceWatermark(ctx, request.NetworkID, request.IdentityID, event.ID, now)
		if err != nil {
			return err
		}
		event.Epoch = watermark.Epoch
		if err := tx.PutEvent(ctx, event); err != nil {
			return err
		}
		revoked, err := c.sessions.RevokeSessionsByIdentities(ctx, []uuid.UUID{request.IdentityID})
		if err != nil {
			return err
		}
		result.RevokedSessions = revoked

		deliveries := make([]Delivery, 0, len(targets))
		for _, target := range targets {
			deliveries = append(deliveries, Delivery{
				ID:            uuid.Must(uuid.NewV4()),
				EventID:       event.ID,
				TargetKey:     target.Key,
				Endpoint:      target.Endpoint,
				Status:        DeliveryPending,
				NextAttemptAt: now,
				CreatedAt:     now,
				UpdatedAt:     now,
			})
		}
		if err := tx.PutDeliveries(ctx, deliveries); err != nil {
			return err
		}
		result.Deliveries = deliveries
		return nil
	})
	if err != nil {
		return nil, err
	}
	result.Event = event

	if c.signer != nil {
		signed, err := c.signer.Sign(event)
		if err != nil {
			return nil, err
		}
		result.Signature = signed.Signature
		result.KeyID = signed.KeyID
	}
	return result, nil
}

func (c *Coordinator) ApplyRemote(ctx context.Context, signed SignedEvent) (ApplyOutcome, error) {
	now := c.now().UTC()
	if c.verifier != nil {
		if err := c.verifier.Verify(signed); err != nil {
			return ApplyOutcome{}, err
		}
	}
	if err := signed.Event.Validate(now); err != nil {
		return ApplyOutcome{}, err
	}

	var outcome ApplyOutcome
	err := c.backend.WithTx(ctx, func(ctx context.Context, tx Tx) error {
		applied, err := tx.ApplyEvent(ctx, signed.Event)
		if err != nil {
			return err
		}
		outcome = applied
		if applied.Duplicate || applied.Stale {
			return nil
		}
		identityIDs := []uuid.UUID{signed.IdentityID}
		if c.identityResolver != nil {
			resolved, err := c.identityResolver.ResolveIdentityIDs(ctx, signed.Event)
			if err != nil {
				return err
			}
			if len(resolved) > 0 {
				identityIDs = resolved
			}
		}
		revoked, err := c.sessions.RevokeSessionsByIdentities(ctx, identityIDs)
		if err != nil {
			return err
		}
		outcome.RevokedSessions = revoked
		return nil
	})
	if err != nil {
		return ApplyOutcome{}, err
	}
	return outcome, nil
}

func (c *Coordinator) Policy() Policy { return c.policy }

func (c *Coordinator) Backend() Backend { return c.backend }
