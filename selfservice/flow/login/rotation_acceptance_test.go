// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package login_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	stdtotp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/ory/kratos/driver"
	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/selfservice/strategy/totp"
	"github.com/ory/kratos/session"
	"github.com/ory/kratos/ui/node"
	"github.com/ory/kratos/x"
	"github.com/ory/kratos/x/nosurfx"
	"github.com/ory/x/configx"
	"github.com/ory/x/httprouterx"
	"github.com/ory/x/sqlxx"
)

// createRotationPasswordIdentity creates an active identity with a password
// credential and optionally a TOTP credential. It returns the identity and
// the TOTP secret (empty when TOTP is not enrolled).
func createRotationPasswordIdentity(t *testing.T, reg *driver.RegistryDefault, identifier, password string, withTOTP bool) (*identity.Identity, string) {
	t.Helper()
	hashed, err := reg.Hasher(t.Context()).Generate(t.Context(), []byte(password))
	require.NoError(t, err)

	id := &identity.Identity{
		State:    identity.StateActive,
		SchemaID: config.DefaultIdentityTraitsSchemaID,
		Traits:   identity.Traits(`{"email":"` + identifier + `"}`),
		Credentials: map[identity.CredentialsType]identity.Credentials{
			identity.CredentialsTypePassword: {
				Type:        identity.CredentialsTypePassword,
				Identifiers: []string{identifier},
				Config:      sqlxx.JSONRawMessage(`{"hashed_password":"` + string(hashed) + `"}`),
			},
		},
	}
	require.NoError(t, reg.PrivilegedIdentityPool().CreateIdentity(t.Context(), id))

	secret := ""
	if withTOTP {
		key, err := totp.NewKey(t.Context(), "rotation-acceptance", reg)
		require.NoError(t, err)
		secret = key.Secret()
		id.SetCredentials(identity.CredentialsTypeTOTP, identity.Credentials{
			Type:        identity.CredentialsTypeTOTP,
			Identifiers: []string{id.ID.String()},
			Config:      sqlxx.JSONRawMessage(`{"totp_url":"` + string(key.URL()) + `"}`),
		})
		require.NoError(t, reg.IdentityManager().Update(t.Context(), id, identity.ManagerAllowWriteProtectedTraits))
	}
	return id, secret
}

// createAcceptanceSession persists an active session for the identity.
func createAcceptanceSession(t *testing.T, reg *driver.RegistryDefault, id *identity.Identity, method identity.CredentialsType, aal identity.AuthenticatorAssuranceLevel) *session.Session {
	t.Helper()
	now := time.Now().UTC()
	sess := session.NewInactiveSession()
	sess.Active = true
	sess.IdentityID = id.ID
	sess.Identity = id
	sess.IssuedAt = now
	sess.AuthenticatedAt = now
	sess.ExpiresAt = now.Add(time.Hour)
	sess.CompletedLoginFor(method, aal)
	sess.SetAuthenticatorAssuranceLevel()
	require.NoError(t, reg.SessionPersister().UpsertSession(t.Context(), sess))
	return sess
}

// assertRotationPersisted asserts that the predecessor token/session is
// revoked and that newID is an active session at the expected AAL.
func assertRotationPersisted(t *testing.T, reg *driver.RegistryDefault, oldToken string, oldID, newID uuid.UUID, wantAAL identity.AuthenticatorAssuranceLevel) {
	t.Helper()
	ctx := t.Context()

	old, err := reg.SessionPersister().GetSessionByToken(ctx, oldToken, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	assert.Equal(t, oldID, old.ID)
	assert.False(t, old.Active, "the predecessor session must be immediately invalidated")
	assert.False(t, old.IsActive())

	newSess, err := reg.SessionPersister().GetSession(ctx, newID, session.ExpandNothing)
	require.NoError(t, err)
	assert.True(t, newSess.Active, "the rotated session must be active")
	assert.Equal(t, wantAAL, newSess.AuthenticatorAssuranceLevel)

	req := httptest.NewRequest(http.MethodGet, "/sessions/whoami", nil)
	req.Header.Set("X-Session-Token", oldToken)
	_, err = reg.SessionManager().FetchFromRequest(ctx, req, session.ExpandNothing, identity.ExpandNothing)
	require.Error(t, err, "the old session token must no longer authenticate")
}

// TestSessionRotationAcceptance drives the three required login paths with a
// pre-existing session credential (the session-fixation / AAL-upgrade vector)
// and verifies that the session ID always changes and the old session is
// immediately revoked.
func TestSessionRotationAcceptance(t *testing.T) {
	ctx := t.Context()
	conf, reg := pkg.NewFastRegistryWithMocks(t,
		configx.WithValues(testhelpers.DefaultIdentitySchemaConfig("file://./stub/password.schema.json")),
	)
	testhelpers.StrategyEnable(t, conf, identity.CredentialsTypePassword.String(), true)
	testhelpers.StrategyEnable(t, conf, identity.CredentialsTypeTOTP.String(), true)

	routerPublic := httprouterx.NewRouterPublic()
	ts, _ := testhelpers.NewKratosServerWithRouters(t, reg, routerPublic, httprouterx.NewRouterAdminWithPrefix())
	testhelpers.NewLoginUIFlowEchoServer(t, reg)
	echoTS := testhelpers.NewRedirSessionEchoTS(t, reg)

	// installCookieSession registers a mock endpoint that creates an AAL1
	// password session and issues its cookie into the test client jar.
	installCookieSession := func(path string, id *identity.Identity) *session.Session {
		var installed *session.Session
		routerPublic.GET(path, func(w http.ResponseWriter, r *http.Request) {
			sess, err := testhelpers.NewActiveSession(r, reg, id, time.Now().UTC(),
				identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)
			require.NoError(t, err)
			require.NoError(t, reg.SessionPersister().UpsertSession(r.Context(), sess))
			require.NoError(t, reg.SessionManager().IssueCookie(r.Context(), w, r, sess))
			installed = sess
		})
		return installed
	}

	t.Run("password login with pre-existing session rotates", func(t *testing.T) {
		identifier := "rot-pwd-" + uuid.Must(uuid.NewV4()).String() + "@example.com"
		id, _ := createRotationPasswordIdentity(t, reg, identifier, "password-rotation-secret", false)

		path := "/mock-rotation-pwd-" + uuid.Must(uuid.NewV4()).String()
		installCookieSession(path, id)
		client := testhelpers.NewClientWithCookies(t)
		testhelpers.MockHydrateCookieClient(t, client, ts.URL+path)

		// The mock endpoint ran during hydration; recover the installed session
		// from the database by listing the identity's sessions.
		old := latestSessionForIdentity(t, reg, id.ID)
		oldID, oldToken := old.ID, old.Token

		// A refresh login re-authenticates while presenting the old cookie.
		f := testhelpers.InitializeLoginFlowViaBrowser(t, client, ts, true, false, false, false)
		values := url.Values{
			"method":     {"password"},
			"identifier": {identifier},
			"password":   {"password-rotation-secret"},
			"csrf_token": {nosurfx.FakeCSRFToken},
		}.Encode()

		body, res := testhelpers.LoginMakeRequest(t, false, false, f, client, values)
		require.Equal(t, http.StatusOK, res.StatusCode, body)
		require.Contains(t, res.Request.URL.String(), echoTS.URL, "%s", res.Request.URL.String())

		newID := uuid.FromStringOrNil(gjson.Get(body, "id").String())
		require.NotEqual(t, uuid.Nil, newID, body)
		assert.NotEqual(t, oldID, newID, "password login must issue a new session ID")

		assertRotationPersisted(t, reg, oldToken, oldID, newID, identity.AuthenticatorAssuranceLevel1)
	})

	t.Run("mfa upgrade rotates the upgraded session", func(t *testing.T) {
		identifier := "rot-mfa-" + uuid.Must(uuid.NewV4()).String() + "@example.com"
		id, totpSecret := createRotationPasswordIdentity(t, reg, identifier, "password-rotation-secret", true)
		require.NotEmpty(t, totpSecret)

		path := "/mock-rotation-mfa-" + uuid.Must(uuid.NewV4()).String()
		installCookieSession(path, id)
		client := testhelpers.NewClientWithCookies(t)
		testhelpers.MockHydrateCookieClient(t, client, ts.URL+path)

		old := latestSessionForIdentity(t, reg, id.ID)
		oldID, oldToken := old.ID, old.Token

		// Start an AAL2 login flow while holding the AAL1 session cookie.
		f := testhelpers.InitializeLoginFlowViaBrowser(t, client, ts, false, false, false, false,
			testhelpers.InitFlowWithAAL(identity.AuthenticatorAssuranceLevel2))

		flowReq, err := http.NewRequest(http.MethodGet, ts.URL+login.RouteGetFlow+"?id="+f.Id, nil)
		require.NoError(t, err)
		flowReq.Header.Set("Content-Type", "application/json")
		flowRes, err := client.Do(flowReq)
		require.NoError(t, err)
		flowBody := string(x.MustReadAll(flowRes.Body))
		require.NoError(t, flowRes.Body.Close())
		require.Equal(t, http.StatusOK, flowRes.StatusCode, flowBody)
		csrf := gjson.Get(flowBody, "ui.nodes.#(attributes.name==csrf_token).attributes.value").String()
		require.NotEmpty(t, csrf, flowBody)
		require.NotEmpty(t, gjson.Get(flowBody, "ui.nodes.#(attributes.name==totp_code)").String(), flowBody)

		code, err := stdtotp.GenerateCode(totpSecret, time.Now())
		require.NoError(t, err)
		values := url.Values{
			"method":     {"totp"},
			"totp_code":  {code},
			"csrf_token": {csrf},
		}.Encode()

		// The client follows the 303 to the session-echo return-to server,
		// which echoes the rotated session.
		body, res := testhelpers.LoginMakeRequest(t, false, false, f, client, values)
		require.Equal(t, http.StatusOK, res.StatusCode, body)
		require.Contains(t, res.Request.URL.String(), echoTS.URL, "%s", res.Request.URL.String())

		newID := uuid.FromStringOrNil(gjson.Get(body, "id").String())
		require.NotEqual(t, uuid.Nil, newID, body)
		assert.NotEqual(t, oldID, newID, "MFA upgrade must issue a new session ID")
		assert.Equal(t, string(identity.AuthenticatorAssuranceLevel2),
			gjson.Get(body, "authenticator_assurance_level").String())

		assertRotationPersisted(t, reg, oldToken, oldID, newID, identity.AuthenticatorAssuranceLevel2)
	})

	t.Run("oidc login hook rotates OIDC-shaped session", func(t *testing.T) {
		identifier := "rot-oidc-" + uuid.Must(uuid.NewV4()).String() + "@example.com"
		id, _ := createRotationPasswordIdentity(t, reg, identifier, "unused-password", false)
		old := createAcceptanceSession(t, reg, id, identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)

		initReq := httptest.NewRequest(http.MethodGet, ts.URL+login.RouteInitBrowserFlow, nil)
		f, err := login.NewFlow(reg, initReq, flow.TypeBrowser)
		require.NoError(t, err)

		// The OIDC strategy constructs a fresh inactive session, completes the
		// OIDC method and invokes PostLoginHook directly.
		oidcSess := session.NewInactiveSession()
		oidcSess.CompletedLoginForOIDC(identity.CredentialsTypeOIDC, identity.AuthenticatorAssuranceLevel1,
			"generic", "", "urn:acr", []string{"amr"})

		hookReq := httptest.NewRequest(http.MethodPost, ts.URL+login.RouteSubmitFlow+"?flow="+f.ID.String(), nil)
		hookReq.Header.Set("X-Session-Token", old.Token)
		rec := httptest.NewRecorder()

		require.NoError(t, reg.LoginHookExecutor().PostLoginHook(
			rec, hookReq, node.OpenIDConnectGroup, f, id, oidcSess, "generic"))
		assert.Equal(t, http.StatusSeeOther, rec.Code,
			"expected redirect after browser OIDC login, got %d: %s", rec.Code, rec.Body.String())

		sessions, total, err := reg.SessionPersister().ListSessionsByIdentity(ctx, id.ID, nil, 1, 50, uuid.Nil, session.ExpandNothing)
		require.NoError(t, err)
		require.EqualValues(t, 2, total, "expected predecessor + rotated session")

		var active *session.Session
		for i := range sessions {
			if sessions[i].Active {
				active = &sessions[i]
			}
		}
		require.NotNil(t, active, "exactly one active rotated session must remain")
		assert.NotEqual(t, old.ID, active.ID)
		assert.NotEqual(t, old.Token, active.Token)
		require.Len(t, active.AMR, 1)
		assert.Equal(t, identity.CredentialsTypeOIDC, active.AMR[0].Method)

		assertRotationPersisted(t, reg, old.Token, old.ID, active.ID, identity.AuthenticatorAssuranceLevel1)
	})

	t.Run("mfa upgrade via api returns a working rotated token", func(t *testing.T) {
		identifier := "rot-mfa-api-" + uuid.Must(uuid.NewV4()).String() + "@example.com"
		id, totpSecret := createRotationPasswordIdentity(t, reg, identifier, "password-rotation-secret", true)
		require.NotEmpty(t, totpSecret)

		// The authenticated API client is bound to the AAL1 session token,
		// which the init + submit requests present.
		apiClient := testhelpers.NewHTTPClientWithIdentitySessionToken(ctx, t, reg, id)
		old := latestSessionForIdentity(t, reg, id.ID)
		oldID, oldToken := old.ID, old.Token

		f := testhelpers.InitializeLoginFlowViaAPICtx(ctx, t, apiClient, ts, false,
			testhelpers.InitFlowWithAAL(identity.AuthenticatorAssuranceLevel2))

		code, err := stdtotp.GenerateCode(totpSecret, time.Now())
		require.NoError(t, err)
		values := testhelpers.SDKFormFieldsToURLValues(f.Ui.Nodes)
		values.Set("method", string(identity.CredentialsTypeTOTP))
		values.Set("totp_code", code)
		payload := testhelpers.EncodeFormAsJSON(t, true, values)

		body, res := testhelpers.LoginMakeRequest(t, true, false, f, apiClient, payload)
		require.Equal(t, http.StatusOK, res.StatusCode, body)

		newToken := gjson.Get(body, "session_token").String()
		newID := uuid.FromStringOrNil(gjson.Get(body, "session.id").String())
		require.NotEmpty(t, newToken, body)
		require.NotEqual(t, uuid.Nil, newID, body)
		assert.NotEqual(t, oldID, newID)
		assert.NotEqual(t, oldToken, newToken)
		assert.Equal(t, string(identity.AuthenticatorAssuranceLevel2),
			gjson.Get(body, "session.authenticator_assurance_level").String())

		// The rotated token authenticates against whoami with a plain client
		// (no stale transport header), while the old token is rejected.
		plain := testhelpers.NewTestClient(t)
		whoReq, err := http.NewRequest(http.MethodGet, ts.URL+session.RouteWhoami, nil)
		require.NoError(t, err)
		whoReq.Header.Set("Authorization", "Bearer "+newToken)
		whoRes, err := plain.Do(whoReq)
		require.NoError(t, err)
		whoBody := string(x.MustReadAll(whoRes.Body))
		require.NoError(t, whoRes.Body.Close())
		assert.Equal(t, http.StatusOK, whoRes.StatusCode, whoBody)
		assert.Equal(t, newID.String(), gjson.Get(whoBody, "id").String())

		oldReq, err := http.NewRequest(http.MethodGet, ts.URL+session.RouteWhoami, nil)
		require.NoError(t, err)
		oldReq.Header.Set("Authorization", "Bearer "+oldToken)
		oldRes, err := plain.Do(oldReq)
		require.NoError(t, err)
		require.NoError(t, oldRes.Body.Close())
		assert.Equal(t, http.StatusUnauthorized, oldRes.StatusCode)

		assertRotationPersisted(t, reg, oldToken, oldID, newID, identity.AuthenticatorAssuranceLevel2)
	})

	t.Run("rotation can be disabled to preserve legacy session identity", func(t *testing.T) {
		conf.MustSet(ctx, config.ViperKeySessionRotationEnabled, false)
		t.Cleanup(func() {
			conf.MustSet(ctx, config.ViperKeySessionRotationEnabled, true)
		})

		identifier := "rot-disabled-" + uuid.Must(uuid.NewV4()).String() + "@example.com"
		id, _ := createRotationPasswordIdentity(t, reg, identifier, "password-rotation-secret", false)
		old := createAcceptanceSession(t, reg, id, identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)

		initReq := httptest.NewRequest(http.MethodGet, ts.URL+login.RouteInitBrowserFlow, nil)
		f, err := login.NewFlow(reg, initReq, flow.TypeBrowser)
		require.NoError(t, err)

		// MFA-upgrade shape: the hook receives the persisted predecessor session.
		current, err := reg.SessionPersister().GetSessionByToken(ctx, old.Token, session.ExpandNothing, identity.ExpandNothing)
		require.NoError(t, err)
		current.CompletedLoginFor(identity.CredentialsTypeTOTP, identity.AuthenticatorAssuranceLevel2)
		current.SetAuthenticatorAssuranceLevel()

		hookReq := httptest.NewRequest(http.MethodPost, ts.URL+login.RouteSubmitFlow+"?flow="+f.ID.String(), nil)
		hookReq.Header.Set("X-Session-Token", old.Token)
		rec := httptest.NewRecorder()

		require.NoError(t, reg.LoginHookExecutor().PostLoginHook(rec, hookReq, node.DefaultGroup, f, id, current, ""))

		stored, err := reg.SessionPersister().GetSession(ctx, old.ID, session.ExpandNothing)
		require.NoError(t, err)
		assert.True(t, stored.Active, "with rotation disabled the existing session stays active")
		assert.Equal(t, old.Token, stored.Token, "with rotation disabled the session token is unchanged")
	})

	t.Run("revoke_other_sessions config enforces concurrent login control", func(t *testing.T) {
		conf.MustSet(ctx, config.ViperKeySessionRotationRevokeOtherSessions, true)
		t.Cleanup(func() {
			conf.MustSet(ctx, config.ViperKeySessionRotationRevokeOtherSessions, false)
		})

		identifier := "rot-conc-cfg-" + uuid.Must(uuid.NewV4()).String() + "@example.com"
		id, _ := createRotationPasswordIdentity(t, reg, identifier, "password-rotation-secret", false)

		old := createAcceptanceSession(t, reg, id, identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)
		other := createAcceptanceSession(t, reg, id, identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)

		initReq := httptest.NewRequest(http.MethodGet, ts.URL+login.RouteInitBrowserFlow, nil)
		f, err := login.NewFlow(reg, initReq, flow.TypeBrowser)
		require.NoError(t, err)

		current, err := reg.SessionPersister().GetSessionByToken(ctx, old.Token, session.ExpandNothing, identity.ExpandNothing)
		require.NoError(t, err)
		current.CompletedLoginFor(identity.CredentialsTypeTOTP, identity.AuthenticatorAssuranceLevel2)
		current.SetAuthenticatorAssuranceLevel()

		hookReq := httptest.NewRequest(http.MethodPost, ts.URL+login.RouteSubmitFlow+"?flow="+f.ID.String(), nil)
		hookReq.Header.Set("X-Session-Token", old.Token)
		rec := httptest.NewRecorder()

		require.NoError(t, reg.LoginHookExecutor().PostLoginHook(rec, hookReq, node.DefaultGroup, f, id, current, ""))
		assert.Equal(t, http.StatusSeeOther, rec.Code)

		for _, sid := range []uuid.UUID{old.ID, other.ID} {
			got, err := reg.SessionPersister().GetSession(ctx, sid, session.ExpandNothing)
			require.NoError(t, err)
			assert.False(t, got.Active, "predecessor and concurrent sessions must be revoked: %s", sid)
		}

		sessions, total, err := reg.SessionPersister().ListSessionsByIdentity(ctx, id.ID, nil, 1, 50, uuid.Nil, session.ExpandNothing)
		require.NoError(t, err)
		require.EqualValues(t, 3, total) // old + other + rotated
		var activeCount int
		var rotatedID uuid.UUID
		for i := range sessions {
			if sessions[i].Active {
				activeCount++
				rotatedID = sessions[i].ID
			}
		}
		assert.Equal(t, 1, activeCount, "only the rotated session remains active")
		assert.NotEqual(t, uuid.Nil, rotatedID)
		assert.NotEqual(t, old.ID, rotatedID)
	})
}

// latestSessionForIdentity returns the most recently created session of the
// identity (the mock-hydrated AAL1 session in the cookie tests).
func latestSessionForIdentity(t *testing.T, reg *driver.RegistryDefault, identityID uuid.UUID) *session.Session {
	t.Helper()
	sessions, _, err := reg.SessionPersister().ListSessionsByIdentity(t.Context(), identityID, nil, 1, 10, uuid.Nil, session.ExpandNothing)
	require.NoError(t, err)
	require.NotEmpty(t, sessions)
	latest := sessions[0]
	for i := range sessions {
		if sessions[i].CreatedAt.After(latest.CreatedAt) {
			latest = sessions[i]
		}
	}
	return &latest
}
