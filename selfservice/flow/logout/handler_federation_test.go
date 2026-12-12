package logout_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/federation"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/selfservice/flow/logout"
	"github.com/ory/kratos/session"
	"github.com/ory/kratos/x"
)

func TestLogoutRevokesEverySessionForIdentity(t *testing.T) {
	ctx := t.Context()
	conf, reg := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(conf, "file://./stub/identity.schema.json")
	public, _, _, _ := testhelpers.NewKratosServerWithCSRFAndRouters(t, reg)

	identityID := x.NewUUID()
	user := &identity.Identity{
		ID:       identityID,
		SchemaID: config.DefaultIdentityTraitsSchemaID,
		State:    identity.StateActive,
		Traits:   identity.Traits(`{"email":"federated-` + x.NewUUID().String() + `@example.com"}`),
	}
	require.NoError(t, reg.PrivilegedIdentityPool().CreateIdentity(ctx, user))

	newSession := func() *session.Session {
		req := testhelpers.NewTestHTTPRequest(t, http.MethodGet, "/sessions/whoami", nil)
		sess, err := testhelpers.NewActiveSession(req, reg, user, time.Now().UTC(), identity.CredentialsTypeOIDC, identity.AuthenticatorAssuranceLevel1)
		require.NoError(t, err)
		require.NoError(t, reg.SessionPersister().UpsertSession(ctx, sess))
		return sess
	}

	sessionA := newSession()
	sessionB := newSession()
	require.NotEqual(t, sessionA.ID, sessionB.ID)

	hc := testhelpers.NewDebugClient(t)
	body, err := json.Marshal(map[string]string{"session_token": sessionA.Token})
	require.NoError(t, err)
	_, response := testhelpers.HTTPRequestJSON(t, hc, http.MethodDelete, public.URL+logout.RouteAPIFlow, json.RawMessage(body))
	require.Equal(t, http.StatusNoContent, response.StatusCode)

	actualA, err := reg.SessionPersister().GetSession(ctx, sessionA.ID, session.ExpandNothing)
	require.NoError(t, err)
	actualB, err := reg.SessionPersister().GetSession(ctx, sessionB.ID, session.ExpandNothing)
	require.NoError(t, err)
	assert.False(t, actualA.IsActive(), "the session used for logout must be revoked")
	assert.False(t, actualB.IsActive(), "every other session of the federated identity must be revoked")

	coordinator := reg.FederationLogout(ctx)
	idempotencyKey := federation.IdempotencyKeyForLogout(sessionA.NID, identityID, sessionA.ID)
	event, ok, err := coordinator.Backend().FindEventByIdempotencyKey(ctx, sessionA.NID, idempotencyKey)
	require.NoError(t, err)
	require.True(t, ok, "federation revocation event must be persisted")
	assert.Equal(t, uint64(1), event.Epoch)
	assert.Equal(t, federation.ReasonUserLogout, event.Reason)
	assert.Equal(t, "localhost", event.OriginDomain)

	stats, err := coordinator.Backend().DeliveryStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, federation.DeliveryStats{}, stats)
}

func TestFederationReceiverRouteRejectsUnsignedEvent(t *testing.T) {
	_, reg := pkg.NewFastRegistryWithMocks(t)
	public, _, _, _ := testhelpers.NewKratosServerWithCSRFAndRouters(t, reg)

	hc := testhelpers.NewDebugClient(t)
	payload := fmt.Sprintf(`{"protocol":"%s","id":"%s","idempotency_key":"k","network_id":"%s","identity_id":"%s","epoch":1,"reason":"user_logout","issued_at":"2026-12-12T12:00:00Z","expires_at":"2026-12-13T12:00:00Z"}`,
		federation.ProtocolVersion, x.NewUUID(), x.NewUUID(), x.NewUUID())
	_, response := testhelpers.HTTPRequestJSON(t, hc, http.MethodPost, public.URL+federation.RouteRevocationEvents, json.RawMessage(payload))
	require.Equal(t, http.StatusUnauthorized, response.StatusCode)
}

type testFederationRevoker struct {
	mu    sync.Mutex
	calls int
	ids   []uuid.UUID
}

func (r *testFederationRevoker) RevokeSessionsByIdentities(_ context.Context, identityIDs []uuid.UUID) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.ids = append(r.ids, identityIDs...)
	return len(identityIDs), nil
}

func (r *testFederationRevoker) CallCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func TestFederationOutboxDeliversSignedEventToRemoteDomain(t *testing.T) {
	ctx := t.Context()
	sharedSecret := []byte("cross-domain-shared-secret")
	receiverKeyring, err := federation.NewHMACKeyring("default", [][]byte{sharedSecret})
	require.NoError(t, err)
	receiverRevoker := &testFederationRevoker{}
	receiverCoordinator := federation.NewCoordinator(
		federation.NewMemoryBackend(),
		receiverRevoker,
		federation.WithVerifier(receiverKeyring),
		federation.WithClock(time.Now),
	)
	receiverServer := httptest.NewServer(federation.NewHandler(receiverCoordinator))
	defer receiverServer.Close()

	conf, reg := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(conf, "file://./stub/identity.schema.json")
	conf.MustSet(ctx, config.ViperKeySecretsDefault, []string{string(sharedSecret)})
	conf.MustSet(ctx, config.ViperKeyFederationLogoutTargets, []federation.Target{{
		Key:      "domain-b",
		Domain:   "b.example",
		Endpoint: receiverServer.URL + federation.RouteRevocationEvents,
	}})

	public, _, _, _ := testhelpers.NewKratosServerWithCSRFAndRouters(t, reg)
	user := &identity.Identity{
		ID:       x.NewUUID(),
		SchemaID: config.DefaultIdentityTraitsSchemaID,
		State:    identity.StateActive,
		Traits:   identity.Traits(`{"email":"federated-outbox-` + x.NewUUID().String() + `@example.com"}`),
	}
	require.NoError(t, reg.PrivilegedIdentityPool().CreateIdentity(ctx, user))
	req := testhelpers.NewTestHTTPRequest(t, http.MethodGet, "/sessions/whoami", nil)
	sess, err := testhelpers.NewActiveSession(req, reg, user, time.Now().UTC(), identity.CredentialsTypeOIDC, identity.AuthenticatorAssuranceLevel1)
	require.NoError(t, err)
	require.NoError(t, reg.SessionPersister().UpsertSession(ctx, sess))

	hc := testhelpers.NewDebugClient(t)
	body, err := json.Marshal(map[string]string{"session_token": sess.Token})
	require.NoError(t, err)
	_, response := testhelpers.HTTPRequestJSON(t, hc, http.MethodDelete, public.URL+logout.RouteAPIFlow, json.RawMessage(body))
	require.Equal(t, http.StatusNoContent, response.StatusCode)

	report, err := reg.FederationWorker(ctx).DispatchOnce(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, report.Delivered)
	assert.Equal(t, 0, report.Retried)
	assert.Equal(t, 1, receiverRevoker.CallCount())
	assert.Equal(t, []uuid.UUID{user.ID}, receiverRevoker.ids)

	stats, err := reg.FederationLogout(ctx).Backend().DeliveryStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, stats.Delivered)
}
