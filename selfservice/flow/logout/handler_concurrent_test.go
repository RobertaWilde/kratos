// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package logout_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/selfservice/flow/logout"
	"github.com/ory/kratos/session"
)

func TestConcurrentNativeLogoutSameSessionLeavesNoActiveSession(t *testing.T) {
	ctx := t.Context()
	conf, reg := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(conf, "file://./stub/identity.schema.json")
	public, _, _, _ := testhelpers.NewKratosServerWithCSRFAndRouters(t, reg)
	sess := testhelpers.CreateSession(t, reg)

	const concurrency = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	statuses := make(chan int, concurrency)
	requestErrors := make(chan error, concurrency)

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			body, err := json.Marshal(map[string]string{"session_token": sess.Token})
			if err != nil {
				requestErrors <- err
				return
			}
			req, err := http.NewRequest(http.MethodDelete, public.URL+logout.RouteAPIFlow, bytes.NewReader(body))
			if err != nil {
				requestErrors <- err
				return
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				requestErrors <- err
				return
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			statuses <- res.StatusCode
		}()
	}

	close(start)
	wg.Wait()
	close(statuses)
	close(requestErrors)

	for err := range requestErrors {
		require.NoError(t, err)
	}

	for status := range statuses {
		assert.Equal(t, http.StatusNoContent, status, "concurrent idempotent logout should succeed")
	}

	actual, err := reg.SessionPersister().GetSession(ctx, sess.ID, session.ExpandNothing)
	require.NoError(t, err)
	assert.False(t, actual.IsActive())

	active, total, err := reg.SessionPersister().ListSessionsByIdentity(
		ctx, sess.IdentityID, ptrBool(true), 1, 100, uuid.Nil, session.ExpandNothing,
	)
	require.NoError(t, err)
	assert.EqualValues(t, 0, total)
	assert.Empty(t, active)
}

func ptrBool(value bool) *bool { return &value }
