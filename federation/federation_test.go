package federation_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/federation"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type recordingRevoker struct {
	mu       sync.Mutex
	calls    int
	ids      []uuid.UUID
	sessions map[uuid.UUID]map[uuid.UUID]bool
}

func newRecordingRevoker() *recordingRevoker {
	return &recordingRevoker{sessions: make(map[uuid.UUID]map[uuid.UUID]bool)}
}

func (r *recordingRevoker) RevokeSessionsByIdentities(_ context.Context, identityIDs []uuid.UUID) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.ids = append(r.ids, identityIDs...)
	revoked := 0
	for _, identityID := range identityIDs {
		for sessionID, active := range r.sessions[identityID] {
			if active {
				r.sessions[identityID][sessionID] = false
				revoked++
			}
		}
	}
	if revoked == 0 {
		revoked = len(identityIDs)
	}
	return revoked, nil
}

func (r *recordingRevoker) CallCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

type routingSender struct {
	mu     sync.Mutex
	down   bool
	sent   int
	target *federation.Coordinator
}

func (s *routingSender) Send(ctx context.Context, _ federation.Target, event federation.SignedEvent) error {
	s.mu.Lock()
	s.sent++
	down := s.down
	s.mu.Unlock()
	if down {
		return errors.New("upstream cross-domain endpoint is unavailable")
	}
	_, err := s.target.ApplyRemote(ctx, event)
	return err
}

func (s *routingSender) SetDown(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = down
}

type subjectResolver map[string]uuid.UUID

func (r subjectResolver) ResolveIdentityIDs(_ context.Context, event federation.Event) ([]uuid.UUID, error) {
	if identityID, ok := r[event.FederationID+":"+event.Subject]; ok {
		return []uuid.UUID{identityID}, nil
	}
	return nil, nil
}

func newTestKeyring(t *testing.T) *federation.HMACKeyring {
	t.Helper()
	keyring, err := federation.NewHMACKeyring("active-key", [][]byte{[]byte("cross-domain-shared-secret")})
	require.NoError(t, err)
	return keyring
}

func TestLogoutRevokesIdentityAndStoresOutbox(t *testing.T) {
	ctx := t.Context()
	clock := newFakeClock()
	backend := federation.NewMemoryBackend()
	revoker := newRecordingRevoker()
	keyring := newTestKeyring(t)
	networkID := uuid.Must(uuid.NewV4())
	identityID := uuid.Must(uuid.NewV4())
	sessionID := uuid.Must(uuid.NewV4())
	revoker.sessions[identityID] = map[uuid.UUID]bool{sessionID: true, uuid.Must(uuid.NewV4()): true}

	targets := func(context.Context) []federation.Target {
		return []federation.Target{
			{Key: "domain-b", Domain: "b.example", Endpoint: "https://b.example/federation/v1/revocation/events"},
			{Key: "domain-c", Domain: "c.example", Endpoint: "https://c.example/federation/v1/revocation/events"},
		}
	}
	coordinator := federation.NewCoordinator(backend, revoker,
		federation.WithPolicy(federation.DefaultPolicy()),
		federation.WithSigner(keyring),
		federation.WithClock(clock.Now),
		federation.WithTargets(targets),
	)

	result, err := coordinator.Logout(ctx, federation.LogoutRequest{
		NetworkID:       networkID,
		IdentityID:      identityID,
		SourceSessionID: sessionID,
		Reason:          federation.ReasonUserLogout,
		OriginDomain:    "a.example",
		FederationID:    "idp-primary",
		Subject:         "user-1001",
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), result.Event.Epoch)
	assert.Equal(t, 2, result.RevokedSessions)
	assert.Len(t, result.Deliveries, 2)
	assert.Equal(t, 1, revoker.CallCount())
	assert.Equal(t, []uuid.UUID{identityID}, revoker.ids)
	for sessionID, active := range revoker.sessions[identityID] {
		assert.False(t, active, "session %s must be revoked", sessionID)
	}

	signed := federation.SignedEvent{Event: result.Event, KeyID: result.KeyID, Signature: result.Signature}
	require.NoError(t, keyring.Verify(signed))

	replayed, err := coordinator.Logout(ctx, federation.LogoutRequest{
		NetworkID:       networkID,
		IdentityID:      identityID,
		SourceSessionID: sessionID,
		Reason:          federation.ReasonUserLogout,
		OriginDomain:    "a.example",
	})
	require.NoError(t, err)
	assert.True(t, replayed.Replayed)
	assert.Equal(t, 1, revoker.CallCount())

	stats, err := backend.DeliveryStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, stats.Pending)
}

func TestConcurrentIdPSwitchProducesMonotonicEpochs(t *testing.T) {
	ctx := t.Context()
	backend := federation.NewMemoryBackend()
	revoker := newRecordingRevoker()
	keyring := newTestKeyring(t)
	clock := newFakeClock()
	coordinator := federation.NewCoordinator(backend, revoker,
		federation.WithSigner(keyring),
		federation.WithClock(clock.Now),
	)
	networkID := uuid.Must(uuid.NewV4())
	identityID := uuid.Must(uuid.NewV4())
	const count = 32

	var wg sync.WaitGroup
	var mu sync.Mutex
	epochs := make(map[uint64]struct{}, count)
	errs := make(chan error, count)
	start := make(chan struct{})
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			request := federation.LogoutRequest{
				NetworkID:    networkID,
				IdentityID:   identityID,
				Reason:       federation.ReasonIdPSwitch,
				OriginDomain: "a.example",
				FederationID: "idp-new",
				Subject:      fmt.Sprintf("user-%d", i),
				IdempotencyKey: federation.IdempotencyKeyForIdPSwitch(
					networkID, identityID, "idp-new", strconv.Itoa(i),
				),
			}
			result, err := coordinator.Logout(ctx, request)
			if err != nil {
				errs <- err
				return
			}
			mu.Lock()
			epochs[result.Event.Epoch] = struct{}{}
			mu.Unlock()
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Len(t, epochs, count)
	for epoch := uint64(1); epoch <= count; epoch++ {
		_, ok := epochs[epoch]
		assert.True(t, ok, "missing epoch %d", epoch)
	}
	watermark, ok := backend.Watermark(networkID, identityID)
	require.True(t, ok)
	assert.Equal(t, uint64(count), watermark.Epoch)
	assert.Equal(t, count, revoker.CallCount())
	events, err := backend.ReconcileEvents(ctx, time.Time{}, count*2)
	require.NoError(t, err)
	assert.Len(t, events, count)
}

func TestCrossDomainOutageRetriesForAWeekAndThenDelivers(t *testing.T) {
	ctx := t.Context()
	clock := newFakeClock()
	backendA := federation.NewMemoryBackend()
	backendB := federation.NewMemoryBackend()
	revokerA := newRecordingRevoker()
	revokerB := newRecordingRevoker()
	keyring := newTestKeyring(t)

	networkID := uuid.Must(uuid.NewV4())
	identityA := uuid.Must(uuid.NewV4())
	identityB := uuid.Must(uuid.NewV4())
	sessionB := uuid.Must(uuid.NewV4())
	revokerB.sessions[identityB] = map[uuid.UUID]bool{sessionB: true}

	coordinatorB := federation.NewCoordinator(backendB, revokerB,
		federation.WithVerifier(keyring),
		federation.WithIdentityResolver(subjectResolver{"idp-a:user-42": identityB}),
		federation.WithClock(clock.Now),
	)
	sender := &routingSender{down: true, target: coordinatorB}
	coordinatorA := federation.NewCoordinator(backendA, revokerA,
		federation.WithPolicy(federation.DefaultPolicy()),
		federation.WithSigner(keyring),
		federation.WithClock(clock.Now),
		federation.WithTargets(func(context.Context) []federation.Target {
			return []federation.Target{{Key: "domain-b", Domain: "b.example", Endpoint: "https://b.example/federation/v1/revocation/events"}}
		}),
	)
	dispatcher := federation.NewDispatcher(coordinatorA, sender)
	reconciler := federation.NewReconciler(coordinatorA)

	result, err := coordinatorA.Logout(ctx, federation.LogoutRequest{
		NetworkID:    networkID,
		IdentityID:   identityA,
		Reason:       federation.ReasonUserLogout,
		OriginDomain: "a.example",
		FederationID: "idp-a",
		Subject:      "user-42",
	})
	require.NoError(t, err)
	require.Len(t, result.Deliveries, 1)

	step := 6 * time.Minute
	for day := 0; day < 7; day++ {
		for tick := 0; tick < 24; tick++ {
			clock.Add(step)
			report, err := dispatcher.RunOnce(ctx)
			require.NoError(t, err)
			assert.Zero(t, report.Delivered)
			if tick == 23 {
				reconcileReport, err := reconciler.RunOnce(ctx)
				require.NoError(t, err)
				assert.Equal(t, 1, reconcileReport.EventsChecked)
			}
		}
	}
	stats, err := backendA.DeliveryStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, stats.Delivered)
	assert.Equal(t, 1, stats.Retrying)
	assert.Greater(t, sender.sent, 100)
	assert.True(t, revokerB.sessions[identityB][sessionB])

	sender.SetDown(false)
	clock.Add(step)
	report, err := dispatcher.RunOnce(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, report.Delivered)
	assert.False(t, revokerB.sessions[identityB][sessionB])
	assert.Equal(t, 1, revokerB.CallCount())

	stats, err = backendA.DeliveryStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, stats.Delivered)
	assert.Equal(t, 0, stats.Retrying)

	reconcileReport, err := reconciler.RunOnce(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, reconcileReport.EventsChecked)
	assert.Equal(t, 0, reconcileReport.DeliveriesAdded)
}

func TestHTTPReceiverVerifiesSignatureAndAppliesEvent(t *testing.T) {
	ctx := t.Context()
	keyring := newTestKeyring(t)
	sourceCoordinator := federation.NewCoordinator(federation.NewMemoryBackend(), newRecordingRevoker(),
		federation.WithSigner(keyring),
		federation.WithClock(newFakeClock().Now),
	)
	receiverBackend := federation.NewMemoryBackend()
	receiverRevoker := newRecordingRevoker()
	receiverCoordinator := federation.NewCoordinator(receiverBackend, receiverRevoker,
		federation.WithVerifier(keyring),
		federation.WithClock(newFakeClock().Now),
	)
	server := httptest.NewServer(federation.NewHandler(receiverCoordinator))
	defer server.Close()

	result, err := sourceCoordinator.Logout(ctx, federation.LogoutRequest{
		NetworkID:  uuid.Must(uuid.NewV4()),
		IdentityID: uuid.Must(uuid.NewV4()),
		Reason:     federation.ReasonUserLogout,
	})
	require.NoError(t, err)
	signed := federation.SignedEvent{Event: result.Event, KeyID: result.KeyID, Signature: result.Signature}

	sender := federation.NewHTTPSender(time.Second)
	err = sender.Send(ctx, federation.Target{Key: "self", Endpoint: server.URL}, signed)
	require.NoError(t, err)
	assert.Equal(t, 1, receiverRevoker.CallCount())

	badSignature := signed
	badSignature.Signature = "ZmFrZQ"
	payload, err := json.Marshal(badSignature)
	require.NoError(t, err)
	res, err := http.Post(server.URL, "application/json", bytes.NewReader(payload))
	require.NoError(t, err)
	defer res.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)

	res, err = http.Post(server.URL, "application/json", bytes.NewReader([]byte(`{not-json`)))
	require.NoError(t, err)
	defer res.Body.Close()
	assert.Equal(t, http.StatusBadRequest, res.StatusCode)
}
