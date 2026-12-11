package federation

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gofrs/uuid"
)

const (
	ProtocolVersion          = "kratos-federated-logout/v1"
	DefaultPropagationSLA    = 10 * time.Second
	DefaultDispatchInterval  = time.Second
	DefaultReconcileInterval = time.Hour
	DefaultRequestTimeout    = 3 * time.Second
	DefaultInitialBackoff    = 250 * time.Millisecond
	DefaultMaxBackoff        = 5 * time.Minute
	DefaultRetention         = 30 * 24 * time.Hour
	DefaultBatchSize         = 100
	DefaultStaleClaimAge     = 2 * time.Minute
)

type Reason string

const (
	ReasonUserLogout           Reason = "user_logout"
	ReasonIdPSwitch            Reason = "idp_switch"
	ReasonAdminRevoke          Reason = "admin_revoke"
	ReasonIdPBackchannelLogout Reason = "idp_backchannel_logout"
	ReasonReconciliation       Reason = "reconciliation"
)

type DeliveryStatus string

const (
	DeliveryPending   DeliveryStatus = "pending"
	DeliverySending   DeliveryStatus = "sending"
	DeliveryRetrying  DeliveryStatus = "retrying"
	DeliveryDelivered DeliveryStatus = "delivered"
)

var (
	ErrInvalidEvent     = errors.New("federation: invalid revocation event")
	ErrInvalidSignature = errors.New("federation: invalid revocation signature")
	ErrUnknownTarget    = errors.New("federation: unknown delivery target")
)

type Event struct {
	Protocol       string    `json:"protocol"`
	ID             string    `json:"id"`
	IdempotencyKey string    `json:"idempotency_key"`
	NetworkID      uuid.UUID `json:"network_id"`
	IdentityID     uuid.UUID `json:"identity_id"`
	FederationID   string    `json:"federation_id,omitempty"`
	Subject        string    `json:"subject,omitempty"`
	Epoch          uint64    `json:"epoch"`
	Reason         Reason    `json:"reason"`
	OriginDomain   string    `json:"origin_domain"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type SignedEvent struct {
	Event
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

type Watermark struct {
	NetworkID  uuid.UUID `json:"network_id" db:"nid"`
	IdentityID uuid.UUID `json:"identity_id" db:"identity_id"`
	Epoch      uint64    `json:"epoch" db:"epoch"`
	EventID    string    `json:"event_id" db:"event_id"`
	RevokedAt  time.Time `json:"revoked_at" db:"revoked_at"`
}

type Target struct {
	Key      string `json:"key" koanf:"key"`
	Domain   string `json:"domain" koanf:"domain"`
	Endpoint string `json:"endpoint" koanf:"endpoint"`
}

func (t Target) Validate() error {
	if strings.TrimSpace(t.Key) == "" {
		return fmt.Errorf("%w: target key is required", ErrInvalidEvent)
	}
	if strings.TrimSpace(t.Endpoint) == "" {
		return fmt.Errorf("%w: target %q endpoint is required", ErrInvalidEvent, t.Key)
	}
	if !strings.HasPrefix(t.Endpoint, "https://") && !strings.HasPrefix(t.Endpoint, "http://") {
		return fmt.Errorf("%w: target %q endpoint must be an HTTP(S) URL", ErrInvalidEvent, t.Key)
	}
	return nil
}

type Delivery struct {
	ID            uuid.UUID      `json:"id" db:"id"`
	EventID       string         `json:"event_id" db:"event_id"`
	TargetKey     string         `json:"target_key" db:"target_key"`
	Endpoint      string         `json:"endpoint" db:"endpoint"`
	Status        DeliveryStatus `json:"status" db:"status"`
	Attempts      int            `json:"attempts" db:"attempts"`
	NextAttemptAt time.Time      `json:"next_attempt_at" db:"next_attempt_at"`
	LastError     string         `json:"last_error,omitempty" db:"last_error"`
	CreatedAt     time.Time      `json:"created_at" db:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at" db:"updated_at"`
	DeliveredAt   *time.Time     `json:"delivered_at,omitempty" db:"delivered_at"`
}

type Receipt struct {
	EventID      string    `json:"event_id" db:"event_id"`
	NetworkID    uuid.UUID `json:"network_id" db:"nid"`
	SourceDomain string    `json:"source_domain" db:"source_domain"`
	IdentityID   uuid.UUID `json:"identity_id" db:"identity_id"`
	Epoch        uint64    `json:"epoch" db:"epoch"`
	ReceivedAt   time.Time `json:"received_at" db:"received_at"`
}

type LogoutRequest struct {
	NetworkID       uuid.UUID
	IdentityID      uuid.UUID
	SourceSessionID uuid.UUID
	Reason          Reason
	OriginDomain    string
	FederationID    string
	Subject         string
	IdempotencyKey  string
}

type LogoutResult struct {
	Event           Event
	Signature       string
	KeyID           string
	RevokedSessions int
	Deliveries      []Delivery
	Replayed        bool
}

type ApplyOutcome struct {
	EventID         string
	Duplicate       bool
	Stale           bool
	Epoch           uint64
	RevokedSessions int
}

type DeliveryStats struct {
	Pending   int `json:"pending"`
	Sending   int `json:"sending"`
	Retrying  int `json:"retrying"`
	Delivered int `json:"delivered"`
	Dead      int `json:"dead"`
}

type Policy struct {
	PropagationSLA    time.Duration
	DispatchInterval  time.Duration
	ReconcileInterval time.Duration
	RequestTimeout    time.Duration
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	Retention         time.Duration
	StaleClaimAge     time.Duration
	BatchSize         int
}

func DefaultPolicy() Policy {
	return Policy{
		PropagationSLA:    DefaultPropagationSLA,
		DispatchInterval:  DefaultDispatchInterval,
		ReconcileInterval: DefaultReconcileInterval,
		RequestTimeout:    DefaultRequestTimeout,
		InitialBackoff:    DefaultInitialBackoff,
		MaxBackoff:        DefaultMaxBackoff,
		Retention:         DefaultRetention,
		StaleClaimAge:     DefaultStaleClaimAge,
		BatchSize:         DefaultBatchSize,
	}
}

func (p Policy) withDefaults() Policy {
	d := DefaultPolicy()
	if p.PropagationSLA <= 0 {
		p.PropagationSLA = d.PropagationSLA
	}
	if p.DispatchInterval <= 0 {
		p.DispatchInterval = d.DispatchInterval
	}
	if p.ReconcileInterval <= 0 {
		p.ReconcileInterval = d.ReconcileInterval
	}
	if p.RequestTimeout <= 0 {
		p.RequestTimeout = d.RequestTimeout
	}
	if p.InitialBackoff <= 0 {
		p.InitialBackoff = d.InitialBackoff
	}
	if p.MaxBackoff <= 0 {
		p.MaxBackoff = d.MaxBackoff
	}
	if p.Retention <= 0 {
		p.Retention = d.Retention
	}
	if p.StaleClaimAge <= 0 {
		p.StaleClaimAge = d.StaleClaimAge
	}
	if p.BatchSize <= 0 {
		p.BatchSize = d.BatchSize
	}
	if p.MaxBackoff < p.InitialBackoff {
		p.MaxBackoff = p.InitialBackoff
	}
	return p
}

func (p Policy) Backoff(attempt int) time.Duration {
	if attempt <= 1 {
		return p.InitialBackoff
	}
	shift := min(attempt-1, 10)
	backoff := p.InitialBackoff << shift
	if backoff <= 0 || backoff > p.MaxBackoff {
		return p.MaxBackoff
	}
	return backoff
}

func (e Event) Validate(now time.Time) error {
	return e.validate(now, true)
}

func (e Event) validateForIssue(now time.Time) error {
	return e.validate(now, false)
}

func (e Event) validate(now time.Time, requireEpoch bool) error {
	if e.Protocol != ProtocolVersion {
		return fmt.Errorf("%w: unsupported protocol %q", ErrInvalidEvent, e.Protocol)
	}
	if _, err := uuid.FromString(e.ID); err != nil {
		return fmt.Errorf("%w: event id: %v", ErrInvalidEvent, err)
	}
	if strings.TrimSpace(e.IdempotencyKey) == "" {
		return fmt.Errorf("%w: idempotency key is required", ErrInvalidEvent)
	}
	if e.NetworkID.IsNil() || e.IdentityID.IsNil() {
		return fmt.Errorf("%w: network and identity are required", ErrInvalidEvent)
	}
	if requireEpoch && e.Epoch == 0 {
		return fmt.Errorf("%w: epoch must be positive", ErrInvalidEvent)
	}
	switch e.Reason {
	case ReasonUserLogout, ReasonIdPSwitch, ReasonAdminRevoke, ReasonIdPBackchannelLogout, ReasonReconciliation:
	default:
		return fmt.Errorf("%w: unknown reason %q", ErrInvalidEvent, e.Reason)
	}
	if e.IssuedAt.IsZero() || e.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: timestamps are required", ErrInvalidEvent)
	}
	if !e.ExpiresAt.After(e.IssuedAt) {
		return fmt.Errorf("%w: expiry must be after issuance", ErrInvalidEvent)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if e.ExpiresAt.Before(now) {
		return fmt.Errorf("%w: event expired at %s", ErrInvalidEvent, e.ExpiresAt.Format(time.RFC3339Nano))
	}
	return nil
}

func CanonicalPayload(event Event) ([]byte, error) {
	return json.Marshal(event)
}

func SignPayload(event Event, secret []byte) (string, error) {
	payload, err := CanonicalPayload(event)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func VerifyPayload(event Event, signature string, secret []byte) error {
	expected, err := SignPayload(event, secret)
	if err != nil {
		return err
	}
	provided, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("%w: malformed signature", ErrInvalidSignature)
	}
	want, err := base64.RawURLEncoding.DecodeString(expected)
	if err != nil {
		return fmt.Errorf("%w: malformed expected signature", ErrInvalidSignature)
	}
	if !hmac.Equal(provided, want) {
		return ErrInvalidSignature
	}
	return nil
}

type Signer interface {
	KeyID() string
	Sign(event Event) (SignedEvent, error)
}

type Verifier interface {
	Verify(event SignedEvent) error
}

type HMACKeyring struct {
	activeKeyID string
	keys        map[string][]byte
}

func NewHMACKeyring(activeKeyID string, secrets [][]byte) (*HMACKeyring, error) {
	if activeKeyID == "" {
		activeKeyID = "default"
	}
	if len(secrets) == 0 {
		return nil, errors.New("federation: at least one HMAC secret is required")
	}
	keys := make(map[string][]byte, len(secrets))
	for i, secret := range secrets {
		if len(secret) == 0 {
			return nil, fmt.Errorf("federation: secret %d is empty", i)
		}
		keyID := fmt.Sprintf("key-%d", i)
		if i == 0 {
			keys[activeKeyID] = secret
		}
		keys[keyID] = secret
	}
	return &HMACKeyring{activeKeyID: activeKeyID, keys: keys}, nil
}

func (k *HMACKeyring) KeyID() string { return k.activeKeyID }

func (k *HMACKeyring) Sign(event Event) (SignedEvent, error) {
	secret, ok := k.keys[k.activeKeyID]
	if !ok {
		return SignedEvent{}, fmt.Errorf("federation: active signing key %q is not configured", k.activeKeyID)
	}
	signature, err := SignPayload(event, secret)
	if err != nil {
		return SignedEvent{}, err
	}
	return SignedEvent{Event: event, KeyID: k.activeKeyID, Signature: signature}, nil
}

func (k *HMACKeyring) Verify(signed SignedEvent) error {
	secret, ok := k.keys[signed.KeyID]
	if !ok {
		secret, ok = k.keys[k.activeKeyID]
		if !ok {
			return fmt.Errorf("%w: unknown key %q", ErrInvalidSignature, signed.KeyID)
		}
	}
	return VerifyPayload(signed.Event, signed.Signature, secret)
}
