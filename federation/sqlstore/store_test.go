package sqlstore_test

import (
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/federation"
	"github.com/ory/kratos/federation/sqlstore"
	"github.com/ory/kratos/pkg"
)

func TestSQLStoreAppliesRemoteEventsIdempotentlyAndRejectsOlderEpoch(t *testing.T) {
	ctx := t.Context()
	_, reg := pkg.NewFastRegistryWithMocks(t)
	store := sqlstore.New(reg.Persister())
	keyring, err := federation.NewHMACKeyring("default", [][]byte{[]byte("sql-shared-secret")})
	require.NoError(t, err)
	coordinator := federation.NewCoordinator(
		store,
		reg.SessionPersister(),
		federation.WithVerifier(keyring),
		federation.WithClock(time.Now),
	)

	networkID := reg.Persister().NetworkID(ctx)
	identityID := uuid.Must(uuid.NewV4())
	now := time.Now().UTC()

	event := federation.Event{
		Protocol:       federation.ProtocolVersion,
		ID:             uuid.Must(uuid.NewV4()).String(),
		IdempotencyKey: "remote-switch-" + uuid.Must(uuid.NewV4()).String(),
		NetworkID:      networkID,
		IdentityID:     identityID,
		FederationID:   "idp-b",
		Reason:         federation.ReasonIdPSwitch,
		OriginDomain:   "b.example",
		Epoch:          2,
		IssuedAt:       now,
		ExpiresAt:      now.Add(time.Hour),
	}
	signed, err := keyring.Sign(event)
	require.NoError(t, err)

	outcome, err := coordinator.ApplyRemote(ctx, signed)
	require.NoError(t, err)
	assert.False(t, outcome.Duplicate)
	assert.False(t, outcome.Stale)
	assert.Equal(t, uint64(2), outcome.Epoch)

	duplicate, err := coordinator.ApplyRemote(ctx, signed)
	require.NoError(t, err)
	assert.True(t, duplicate.Duplicate)

	older := event
	older.ID = uuid.Must(uuid.NewV4()).String()
	older.IdempotencyKey = "older-switch-" + uuid.Must(uuid.NewV4()).String()
	older.Epoch = 1
	older.IssuedAt = now.Add(-time.Minute)
	older.ExpiresAt = now.Add(time.Hour)
	signedOlder, err := keyring.Sign(older)
	require.NoError(t, err)
	stale, err := coordinator.ApplyRemote(ctx, signedOlder)
	require.NoError(t, err)
	assert.True(t, stale.Stale)
	assert.Equal(t, uint64(2), stale.Epoch)
}
