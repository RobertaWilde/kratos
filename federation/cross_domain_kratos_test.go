// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver"
	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/federation"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/session"
)

func syncStateStatusCode(t *testing.T, baseURL, token string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/sessions/sync/state", nil)
	require.NoError(t, err)
	req.Header.Set("X-Session-Token", token)

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

func createCrossDomainSession(t *testing.T, reg *driver.RegistryDefault, identityID uuid.UUID, domain string) *session.Session {
	t.Helper()
	ctx := t.Context()
	user := &identity.Identity{
		ID:       identityID,
		SchemaID: config.DefaultIdentityTraitsSchemaID,
		State:    identity.StateActive,
		Traits:   identity.Traits(fmt.Sprintf(`{"email":"%s-%s@example.com"}`, domain, uuid.Must(uuid.NewV4()))),
	}
	require.NoError(t, reg.PrivilegedIdentityPool().CreateIdentity(ctx, user))

	req := testhelpers.NewTestHTTPRequest(t, http.MethodGet, "/sessions/whoami", nil)
	sess, err := testhelpers.NewActiveSession(req, reg, user, time.Now().UTC(), identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)
	require.NoError(t, err)
	require.NoError(t, reg.SessionPersister().UpsertSession(ctx, sess))
	return sess
}

func TestTwoKratosDomainsCloseLogoutPropagationWithSyncState(t *testing.T) {
	ctx := t.Context()
	sharedSecret := []byte("two-kratos-cross-domain-shared-secret")
	identityID := uuid.Must(uuid.NewV4())

	confB, regB := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(confB, "file://../session/stub/fake-session.schema.json")
	confB.MustSet(ctx, config.ViperKeySecretsDefault, []string{string(sharedSecret)})
	publicB, _, _, _ := testhelpers.NewKratosServerWithCSRFAndRouters(t, regB)
	sessionB := createCrossDomainSession(t, regB, identityID, "domain-b")
	require.Equal(t, http.StatusOK, syncStateStatusCode(t, publicB.URL, sessionB.Token))

	confA, regA := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(confA, "file://../session/stub/fake-session.schema.json")
	confA.MustSet(ctx, config.ViperKeySecretsDefault, []string{string(sharedSecret)})
	confA.MustSet(ctx, config.ViperKeyFederationLogoutTargets, []federation.Target{{
		Key:      "domain-b",
		Domain:   "b.example",
		Endpoint: publicB.URL + federation.RouteRevocationEvents,
	}})
	publicA, _, _, _ := testhelpers.NewKratosServerWithCSRFAndRouters(t, regA)
	sessionA := createCrossDomainSession(t, regA, identityID, "domain-a")
	require.Equal(t, http.StatusOK, syncStateStatusCode(t, publicA.URL, sessionA.Token))

	client := testhelpers.NewDebugClient(t)
	_, logoutResponse := testhelpers.HTTPRequestJSON(t, client, http.MethodDelete,
		publicA.URL+"/self-service/logout/api",
		map[string]string{"session_token": sessionA.Token},
	)
	require.Equal(t, http.StatusNoContent, logoutResponse.StatusCode)

	report, err := regA.FederationWorker(ctx).DispatchOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, report.Delivered)
	require.Equal(t, 0, report.Retried)

	actualB, err := regB.SessionPersister().GetSession(ctx, sessionB.ID, session.ExpandNothing)
	require.NoError(t, err)
	require.False(t, actualB.IsActive(), "domain B session must be revoked by the signed cross-domain event")

	require.Equal(t, uint64(1), regB.SessionSyncHub().Epoch(identityID))
	require.Equal(t, http.StatusUnauthorized, syncStateStatusCode(t, publicB.URL, sessionB.Token))
	require.Equal(t, http.StatusUnauthorized, syncStateStatusCode(t, publicA.URL, sessionA.Token))

	statsA, err := regA.FederationLogout(ctx).Backend().DeliveryStats(ctx)
	require.NoError(t, err)
	require.Equal(t, federation.DeliveryStats{Delivered: 1}, statsA)

	payload, err := json.Marshal(map[string]any{
		"domain_a_public": publicA.URL,
		"domain_b_public": publicB.URL,
	})
	require.NoError(t, err)
	t.Logf("two-domain verification endpoints: %s", string(payload))
}
