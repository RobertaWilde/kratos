// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sessionsync_test

import (
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"

	sessionsync "github.com/ory/kratos/session/sync"
)

func TestHubRevokeIsMonotonicAndDeliversNotice(t *testing.T) {
	t.Parallel()

	hub := sessionsync.NewHub()
	identityID := uuid.Must(uuid.NewV4())
	events, cancel := hub.Subscribe(identityID)
	defer cancel()

	first := hub.Revoke(identityID, "user_logout")
	require.Equal(t, uint64(1), first.Epoch)

	select {
	case notice := <-events:
		require.Equal(t, first, notice)
	case <-time.After(time.Second):
		t.Fatal("expected revocation notice")
	}

	second := hub.Revoke(identityID, "admin_revoke")
	require.Equal(t, uint64(2), second.Epoch)
	require.Equal(t, "admin_revoke", second.Reason)

	select {
	case notice := <-events:
		require.Equal(t, second, notice)
	case <-time.After(time.Second):
		t.Fatal("expected second revocation notice")
	}

	require.Equal(t, uint64(2), hub.Epoch(identityID))
}

func TestHubConcurrentRevocationsProduceUniqueEpochs(t *testing.T) {
	t.Parallel()

	hub := sessionsync.NewHub()
	identityID := uuid.Must(uuid.NewV4())
	const count = 64

	done := make(chan struct{}, count)
	for i := 0; i < count; i++ {
		go func() {
			hub.Revoke(identityID, "concurrent_logout")
			done <- struct{}{}
		}()
	}
	for i := 0; i < count; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent revocation did not finish")
		}
	}

	require.Equal(t, uint64(count), hub.Epoch(identityID))
}
