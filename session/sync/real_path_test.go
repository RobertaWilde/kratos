// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sessionsync_test

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	sessionsync "github.com/ory/kratos/session/sync"
)

func percentileDuration(values []time.Duration, percentile float64) time.Duration {
	sorted := append([]time.Duration(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(math.Ceil(percentile*float64(len(sorted)))) - 1
	if index < 0 {
		return sorted[0]
	}
	if index >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	return sorted[index]
}

func getSyncState(t *testing.T, baseURL, token string) (int, sessionsync.StateResponse) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+sessionsync.RouteState, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("X-Session-Token", token)
	}

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()

	var state sessionsync.StateResponse
	require.NoError(t, json.NewDecoder(res.Body).Decode(&state))
	return res.StatusCode, state
}

func TestSessionValidationP99Below30Milliseconds(t *testing.T) {
	ctx := t.Context()
	conf, reg := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(conf, "file://../stub/fake-session.schema.json")
	sess := testhelpers.CreateSession(t, reg)

	newRequest := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/sessions/sync/state", nil)
		req.Header.Set("X-Session-Token", sess.Token)
		return req.WithContext(ctx)
	}

	for i := 0; i < 50; i++ {
		require.NoError(t, reg.SessionManager().SessionActiveForRequest(ctx, newRequest()))
	}

	latencies := make([]time.Duration, 0, 500)
	for i := 0; i < 500; i++ {
		start := time.Now()
		require.NoError(t, reg.SessionManager().SessionActiveForRequest(ctx, newRequest()))
		latencies = append(latencies, time.Since(start))
	}

	p50 := percentileDuration(latencies, 0.50)
	p99 := percentileDuration(latencies, 0.99)
	p999 := percentileDuration(latencies, 0.999)
	t.Logf("session validation latency p50=%s p99=%s p999=%s", p50, p99, p999)
	require.Less(t, p99, 30*time.Millisecond, "session validation P99 must not exceed 30ms")
}

func TestFullLogoutPropagatesToAllTabsThroughSyncState(t *testing.T) {
	conf, reg := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(conf, "file://../stub/fake-session.schema.json")
	sess := testhelpers.CreateSession(t, reg)

	public, _, _, _ := testhelpers.NewKratosServerWithCSRFAndRouters(t, reg)

	status, state := getSyncState(t, public.URL, sess.Token)
	require.Equal(t, http.StatusOK, status)
	require.True(t, state.Active)
	require.Equal(t, sess.IdentityID, state.IdentityID)

	status, state = getSyncState(t, public.URL, sess.Token)
	require.Equal(t, http.StatusOK, status)
	require.True(t, state.Active, "a second tab presenting the shared session credential remains active before logout")

	client := testhelpers.NewDebugClient(t)
	_, response := testhelpers.HTTPRequestJSON(t, client, http.MethodDelete,
		public.URL+"/self-service/logout/api",
		map[string]string{"session_token": sess.Token},
	)
	require.Equal(t, http.StatusNoContent, response.StatusCode)

	require.Equal(t, uint64(1), reg.SessionSyncHub().Epoch(sess.IdentityID),
		"the committed federation logout must publish a local tab revocation notice")

	status, state = getSyncState(t, public.URL, sess.Token)
	require.Equal(t, http.StatusUnauthorized, status)
	require.False(t, state.Active)
	require.Equal(t, "session_inactive", state.Reason)
}
