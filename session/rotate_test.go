// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver"
	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/session"
	"github.com/ory/x/configx"
)

// newRotationRegistry builds a registry backed by migrated SQLite.
func newRotationRegistry(t *testing.T) (context.Context, *driver.RegistryDefault) {
	t.Helper()
	ctx := t.Context()
	_, reg := pkg.NewFastRegistryWithMocks(t,
		configx.WithValues(testhelpers.DefaultIdentitySchemaConfig("file://./stub/identity.schema.json")),
	)
	return ctx, reg
}

// newRotationIdentity creates a fresh active identity with a unique email.
func newRotationIdentity(t *testing.T, ctx context.Context, reg *driver.RegistryDefault, label string) *identity.Identity {
	t.Helper()
	ident := &identity.Identity{
		State:    identity.StateActive,
		SchemaID: config.DefaultIdentityTraitsSchemaID,
		Traits:   identity.Traits(`{"email":"rotation-` + label + `-` + uuid.Must(uuid.NewV4()).String() + `@example.com"}`),
	}
	require.NoError(t, reg.PrivilegedIdentityPool().CreateIdentity(ctx, ident))
	return ident
}

// createStoredSession persists an active session for the identity and returns
// it (with its generated ID and token).
func createStoredSession(t *testing.T, ctx context.Context, p session.Persister, ident *identity.Identity, aal identity.AuthenticatorAssuranceLevel, methods ...identity.CredentialsType) *session.Session {
	t.Helper()
	now := time.Now().UTC()
	sess := session.NewInactiveSession()
	sess.Active = true
	sess.IdentityID = ident.ID
	sess.Identity = ident
	sess.IssuedAt = now
	sess.AuthenticatedAt = now
	sess.ExpiresAt = now.Add(time.Hour)
	sess.AuthenticatorAssuranceLevel = aal
	for _, m := range methods {
		sess.CompletedLoginFor(m, aal)
	}
	require.NoError(t, p.UpsertSession(ctx, sess))
	require.NotEqual(t, uuid.Nil, sess.ID)
	return sess
}

func rotationRequest(token string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/self-service/login?flow=flow-1", nil)
	if token != "" {
		r.Header.Set("X-Session-Token", token)
	}
	return r
}

// TestRotateSession_MintsNewIdentityAndRevokesPredecessor is the core
// acceptance for session rotation: the rotated session gets a new ID and
// token, is persisted active, and the presented predecessor is immediately
// revoked. This mirrors the MFA-upgrade case where the authenticated session
// object is the same row as the request credential.
func TestRotateSession_MintsNewIdentityAndRevokesPredecessor(t *testing.T) {
	ctx, reg := newRotationRegistry(t)
	persister := reg.SessionPersister()
	manager := reg.SessionManager()
	ident := newRotationIdentity(t, ctx, reg, "core")

	predecessor := createStoredSession(t, ctx, persister, ident,
		identity.AuthenticatorAssuranceLevel1, identity.CredentialsTypePassword)

	// In the MFA path the strategy/handler mutates and passes the fetched
	// predecessor session itself as the session to activate.
	current, err := persister.GetSessionByToken(ctx, predecessor.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	current.CompletedLoginFor(identity.CredentialsTypeTOTP, identity.AuthenticatorAssuranceLevel2)
	current.SetAuthenticatorAssuranceLevel()

	rotated, err := manager.RotateSession(ctx, rotationRequest(predecessor.Token), current)
	require.NoError(t, err)

	assert.NotEqual(t, predecessor.ID, rotated.ID, "session ID must change after rotation")
	assert.NotEqual(t, predecessor.Token, rotated.Token, "session token must change after rotation")
	assert.NotEqual(t, predecessor.LogoutToken, rotated.LogoutToken, "logout token must change after rotation")
	assert.Equal(t, ident.ID, rotated.IdentityID)
	assert.Equal(t, identity.AuthenticatorAssuranceLevel2, rotated.AuthenticatorAssuranceLevel)
	assert.Len(t, rotated.AMR, 2, "authenticated methods are preserved on the rotated session")

	// The rotated session is stored and resolvable with its new token.
	stored, err := persister.GetSession(ctx, rotated.ID, session.ExpandNothing)
	require.NoError(t, err)
	assert.True(t, stored.Active)
	assert.Equal(t, rotated.Token, stored.Token)

	byNewToken, err := persister.GetSessionByToken(ctx, rotated.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	assert.True(t, byNewToken.IsActive())
	assert.Equal(t, rotated.ID, byNewToken.ID)

	// The predecessor is immediately invalidated: its row exists but is inactive,
	// so FetchFromRequest / IsActive reject it.
	oldByToken, err := persister.GetSessionByToken(ctx, predecessor.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	assert.False(t, oldByToken.Active, "predecessor session must be revoked immediately")
	assert.False(t, oldByToken.IsActive())

	oldByID, err := persister.GetSession(ctx, predecessor.ID, session.ExpandNothing)
	require.NoError(t, err)
	assert.False(t, oldByID.Active)

	// The manager's request fetch rejects the old credential end-to-end.
	req := rotationRequest(predecessor.Token)
	_, err = manager.FetchFromRequest(ctx, req, session.ExpandNothing, identity.ExpandNothing)
	require.Error(t, err)

	// The new credential authenticates.
	newReq := rotationRequest(rotated.Token)
	fetched, err := manager.FetchFromRequest(ctx, newReq, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	assert.Equal(t, rotated.ID, fetched.ID)
}

// TestRotateSession_FreshSessionWithPriorCredential covers the password/OIDC
// shape where the session object handed to the hook is a freshly minted
// inactive session while the request still carries a prior (fixation)
// credential. The request credential is revoked and the fresh session gets a
// new identity of its own.
func TestRotateSession_FreshSessionWithPriorCredential(t *testing.T) {
	ctx, reg := newRotationRegistry(t)
	ident := newRotationIdentity(t, ctx, reg, "fresh")

	prior := createStoredSession(t, ctx, reg.SessionPersister(), ident,
		identity.AuthenticatorAssuranceLevel1, identity.CredentialsTypePassword)

	// A strategy-created session (e.g. OIDC's NewInactiveSession) before
	// ActivateSession has a Nil ID and a random token.
	current := session.NewInactiveSession()
	current.IdentityID = ident.ID
	current.Identity = ident
	now := time.Now().UTC()
	current.Active = true
	current.IssuedAt = now
	current.AuthenticatedAt = now
	current.ExpiresAt = now.Add(time.Hour)
	current.CompletedLoginForOIDC(identity.CredentialsTypeOIDC, identity.AuthenticatorAssuranceLevel1, "generic", "", "acr", []string{"amr"})
	current.SetAuthenticatorAssuranceLevel()

	rotated, err := reg.SessionManager().RotateSession(ctx, rotationRequest(prior.Token), current)
	require.NoError(t, err)

	assert.NotEqual(t, prior.ID, rotated.ID)
	assert.NotEqual(t, current.Token, rotated.Token, "rotation mints a fresh token even for a new session object")
	assert.Equal(t, identity.CredentialsTypeOIDC, rotated.AMR[0].Method)

	old, err := reg.SessionPersister().GetSessionByToken(ctx, prior.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	assert.False(t, old.Active)

	newSess, err := reg.SessionPersister().GetSessionByToken(ctx, rotated.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	assert.True(t, newSess.Active)
}

// TestRotateSession_NoPriorCredential ensures a plain first login without any
// session credential still rotates and stores a valid session.
func TestRotateSession_NoPriorCredential(t *testing.T) {
	ctx, reg := newRotationRegistry(t)
	ident := newRotationIdentity(t, ctx, reg, "none")

	current := session.NewInactiveSession()
	current.IdentityID = ident.ID
	current.Identity = ident
	now := time.Now().UTC()
	current.Active = true
	current.IssuedAt = now
	current.AuthenticatedAt = now
	current.ExpiresAt = now.Add(time.Hour)
	current.CompletedLoginForMethod(session.AuthenticationMethod{Method: identity.CredentialsTypePassword, AAL: identity.AuthenticatorAssuranceLevel1})
	current.SetAuthenticatorAssuranceLevel()

	rotated, err := reg.SessionManager().RotateSession(ctx, rotationRequest(""), current)
	require.NoError(t, err)
	assert.NotEqual(t, uuid.Nil, rotated.ID)

	stored, err := reg.SessionPersister().GetSession(ctx, rotated.ID, session.ExpandNothing)
	require.NoError(t, err)
	assert.True(t, stored.Active)
}

// TestRotateSession_ConcurrentLoginControl verifies the optional policy that
// revokes all other active sessions of the identity (single-session control).
// Without the option, unrelated concurrent sessions are preserved for
// compatibility with multi-device sessions.
func TestRotateSession_ConcurrentLoginControl(t *testing.T) {
	ctx, reg := newRotationRegistry(t)
	persister := reg.SessionPersister()

	ident := newRotationIdentity(t, ctx, reg, "conc")

	predecessor := createStoredSession(t, ctx, persister, ident, identity.AuthenticatorAssuranceLevel1, identity.CredentialsTypePassword)
	other1 := createStoredSession(t, ctx, persister, ident, identity.AuthenticatorAssuranceLevel1, identity.CredentialsTypePassword)
	other2 := createStoredSession(t, ctx, persister, ident, identity.AuthenticatorAssuranceLevel1, identity.CredentialsTypeOIDC)

	current, err := persister.GetSessionByToken(ctx, predecessor.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)

	// Default policy: only the presented predecessor is revoked; other devices
	// keep their sessions (existing multi-session compatibility).
	rotated, err := reg.SessionManager().RotateSession(ctx, rotationRequest(predecessor.Token), current)
	require.NoError(t, err)

	for _, sid := range []uuid.UUID{predecessor.ID} {
		got, err := persister.GetSession(ctx, sid, session.ExpandNothing)
		require.NoError(t, err)
		assert.False(t, got.Active)
	}
	for _, sid := range []uuid.UUID{other1.ID, other2.ID} {
		got, err := persister.GetSession(ctx, sid, session.ExpandNothing)
		require.NoError(t, err)
		assert.True(t, got.Active, "unrelated concurrent sessions stay active by default")
	}

	// Enabling concurrent-login control on a second rotation (new predecessor
	// is the rotated session) revokes every remaining session except the new one.
	nextCurrent, err := persister.GetSessionByToken(ctx, rotated.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)
	rotated2, err := reg.SessionManager().RotateSession(ctx, rotationRequest(rotated.Token), nextCurrent, session.WithRevokeOtherSessions())
	require.NoError(t, err)

	for _, sid := range []uuid.UUID{rotated.ID, other1.ID, other2.ID} {
		got, err := persister.GetSession(ctx, sid, session.ExpandNothing)
		require.NoError(t, err)
		assert.False(t, got.Active, "all other sessions must be revoked under concurrent-login control: %s", sid)
	}
	final, err := persister.GetSession(ctx, rotated2.ID, session.ExpandNothing)
	require.NoError(t, err)
	assert.True(t, final.Active)
}

// TestRotateSession_FailureLeavesStateConsistent verifies fail-closed
// handling: when the rotation transaction cannot run (cancelled context), an
// error is returned and the predecessor remains active (no partial revocation,
// no replacement issued).
func TestRotateSession_FailureLeavesStateConsistent(t *testing.T) {
	ctx, reg := newRotationRegistry(t)
	persister := reg.SessionPersister()

	ident := newRotationIdentity(t, ctx, reg, "fail")

	predecessor := createStoredSession(t, ctx, persister, ident, identity.AuthenticatorAssuranceLevel1, identity.CredentialsTypePassword)
	current, err := persister.GetSessionByToken(ctx, predecessor.Token, session.ExpandNothing, identity.ExpandNothing)
	require.NoError(t, err)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = reg.SessionManager().RotateSession(canceled, rotationRequest(predecessor.Token), current)
	require.Error(t, err)

	got, err := persister.GetSession(ctx, predecessor.ID, session.ExpandNothing)
	require.NoError(t, err)
	assert.True(t, got.Active, "predecessor must remain active when rotation fails")

	// Nil session is a programming error and must not panic.
	_, err = reg.SessionManager().RotateSession(ctx, rotationRequest(""), nil)
	require.Error(t, err)
}
