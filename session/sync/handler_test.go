// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sessionsync_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/ory/x/httprouterx"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/session"
	sessionsync "github.com/ory/kratos/session/sync"
)

type fakeSessionValidator struct {
	session     *session.Session
	fetchErr    error
	activeErr   error
	fetchCalls  int
	activeCalls int
}

func (f *fakeSessionValidator) FetchFromRequest(context.Context, *http.Request, session.Expandables, identity.Expandables) (*session.Session, error) {
	f.fetchCalls++
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	return f.session, nil
}

func (f *fakeSessionValidator) SessionActiveForRequest(context.Context, *http.Request) error {
	f.activeCalls++
	return f.activeErr
}

func newTestSyncServer(t *testing.T, validator sessionsync.SessionValidator, hub *sessionsync.Hub) (*httptest.Server, *sessionsync.Handler) {
	t.Helper()
	handler := sessionsync.NewHandler(validator, hub)
	router := httprouterx.NewRouterPublic()
	handler.RegisterPublicRoutes(router)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server, handler
}

func TestStateEndpointReturnsActiveSessionAndEpoch(t *testing.T) {
	t.Parallel()

	identityID := uuid.Must(uuid.NewV4())
	sessionID := uuid.Must(uuid.NewV4())
	validator := &fakeSessionValidator{session: &session.Session{ID: sessionID, IdentityID: identityID}}
	hub := sessionsync.NewHub()
	server, _ := newTestSyncServer(t, validator, hub)

	getState := func() (int, sessionsync.StateResponse) {
		req, err := http.NewRequest(http.MethodGet, server.URL+sessionsync.RouteState, nil)
		require.NoError(t, err)
		req.Header.Set("X-Session-Token", "same-tab-shared-token")
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()

		var state sessionsync.StateResponse
		require.NoError(t, json.NewDecoder(res.Body).Decode(&state))
		return res.StatusCode, state
	}

	status, state := getState()
	require.Equal(t, http.StatusOK, status)
	require.True(t, state.Active)
	require.Equal(t, identityID, state.IdentityID)
	require.Equal(t, sessionID, state.SessionID)
	require.Equal(t, uint64(0), state.Epoch)

	hub.Revoke(identityID, "user_logout")
	status, state = getState()
	require.Equal(t, http.StatusOK, status)
	require.True(t, state.Active, "the fake validator still represents the database before revocation")
	require.Equal(t, uint64(1), state.Epoch)
	require.Equal(t, 2, validator.fetchCalls)
}

func TestStateEndpointMapsInactiveAndDependencyFailures(t *testing.T) {
	t.Parallel()

	t.Run("inactive", func(t *testing.T) {
		t.Parallel()
		validator := &fakeSessionValidator{fetchErr: session.NewErrNoActiveSessionFound()}
		server, _ := newTestSyncServer(t, validator, sessionsync.NewHub())

		res, err := http.Get(server.URL + sessionsync.RouteState)
		require.NoError(t, err)
		defer res.Body.Close()

		var state sessionsync.StateResponse
		require.NoError(t, json.NewDecoder(res.Body).Decode(&state))
		require.Equal(t, http.StatusUnauthorized, res.StatusCode)
		require.False(t, state.Active)
		require.Equal(t, "session_inactive", state.Reason)
	})

	t.Run("validation dependency degraded", func(t *testing.T) {
		t.Parallel()
		validator := &fakeSessionValidator{fetchErr: errors.New("database unavailable")}
		server, _ := newTestSyncServer(t, validator, sessionsync.NewHub())

		res, err := http.Get(server.URL + sessionsync.RouteState)
		require.NoError(t, err)
		defer res.Body.Close()

		var state sessionsync.StateResponse
		require.NoError(t, json.NewDecoder(res.Body).Decode(&state))
		require.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
		require.True(t, state.Degraded)
		require.Equal(t, "session_state_unavailable", state.Reason)
	})
}

func TestClientAssetIsEmbeddedAndFrameworkAgnostic(t *testing.T) {
	t.Parallel()

	validator := &fakeSessionValidator{session: &session.Session{ID: uuid.Must(uuid.NewV4()), IdentityID: uuid.Must(uuid.NewV4())}}
	server, _ := newTestSyncServer(t, validator, sessionsync.NewHub())

	res, err := http.Get(server.URL + sessionsync.RouteClient)
	require.NoError(t, err)
	defer res.Body.Close()

	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Contains(t, res.Header.Get("Content-Type"), "application/javascript")
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	text := string(body)
	require.Contains(t, text, "BroadcastChannel")
	require.Contains(t, text, sessionsync.RoutePrefix)
	require.Contains(t, text, `"state"`)
	require.Contains(t, text, `"events"`)
	require.Contains(t, text, "kratos:session:")
	require.Contains(t, text, `"revoked"`)
}

func TestEventStreamDeliversRevocation(t *testing.T) {
	t.Parallel()

	identityID := uuid.Must(uuid.NewV4())
	validator := &fakeSessionValidator{session: &session.Session{ID: uuid.Must(uuid.NewV4()), IdentityID: identityID}}
	hub := sessionsync.NewHub()
	server, _ := newTestSyncServer(t, validator, hub)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+sessionsync.RouteEvents, nil)
	require.NoError(t, err)

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Contains(t, res.Header.Get("Content-Type"), "text/event-stream")

	reader := bufio.NewReader(res.Body)
	readEvent := func() (string, map[string]any) {
		eventName := ""
		dataLines := make([]string, 0, 4)
		for {
			line, readErr := reader.ReadString('\n')
			require.NoError(t, readErr)
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			if strings.HasPrefix(line, "event:") {
				eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			}
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		payload := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(strings.Join(dataLines, "")), &payload))
		return eventName, payload
	}

	eventName, initial := readEvent()
	require.Equal(t, "state", eventName)
	require.Equal(t, true, initial["active"])

	go func() {
		time.Sleep(100 * time.Millisecond)
		hub.Revoke(identityID, "user_logout")
	}()

	eventName, revoked := readEvent()
	require.Equal(t, "revoked", eventName)
	require.Equal(t, "user_logout", revoked["reason"])
	require.EqualValues(t, 1, revoked["epoch"])
	require.Equal(t, 1, validator.activeCalls)
}
