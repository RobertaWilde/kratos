// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"
	"github.com/ory/x/configx"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/selfservice/recoverytoken"
)

func reasonOfRecoveryTokenErr(t *testing.T, err error) string {
	t.Helper()
	var de *herodot.DefaultError
	require.ErrorAs(t, err, &de)
	return de.Reason()
}

func TestPersisterRecoveryTokenState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, reg := pkg.NewFastRegistryWithMocks(t,
		configx.WithValues(testhelpers.DefaultIdentitySchemaConfig("file://./stub/identity.schema.json")),
	)
	p := reg.Persister()

	id := identity.NewIdentity(config.DefaultIdentityTraitsSchemaID)
	id.Traits = identity.Traits(`{"email":"recovery-token-state@ory.sh"}`)
	require.NoError(t, reg.IdentityManager().Create(ctx, id))

	issuer, err := recoverytoken.NewIssuer()
	require.NoError(t, err)

	issue := func(t *testing.T) (*recoverytoken.Token, string) {
		t.Helper()
		token, raw, err := issuer.Issue(id.ID, time.Now().UTC())
		require.NoError(t, err)
		token.TokenHMAC = raw
		require.NoError(t, p.CreateRecoveryTokenState(ctx, token))
		return token, raw
	}

	t.Run("case=issue and redeem", func(t *testing.T) {
		token, raw := issue(t)

		stored, err := p.GetRecoveryTokenState(ctx, raw)
		require.NoError(t, err)
		assert.Equal(t, token.ID, stored.ID)
		assert.Equal(t, recoverytoken.StateIssued, stored.State)
		assert.Equal(t, id.ID, stored.IdentityID)
		assert.False(t, stored.IssuedAt.IsZero())
		assert.NotEqual(t, raw, stored.TokenHMAC, "raw token must never be stored")

		redeemed, err := p.RedeemRecoveryTokenState(ctx, raw)
		require.NoError(t, err)
		assert.Equal(t, token.ID, redeemed.ID)
		assert.Equal(t, recoverytoken.StateRedeemed, redeemed.State)
		assert.True(t, redeemed.UsedAt.Valid)

		stored, err = p.GetRecoveryTokenState(ctx, raw)
		require.NoError(t, err)
		assert.Equal(t, recoverytoken.StateRedeemed, stored.State)
	})

	t.Run("case=concurrent redemption of the same token succeeds exactly once", func(t *testing.T) {
		_, raw := issue(t)

		const concurrency = 16
		var wg sync.WaitGroup
		var mu sync.Mutex
		var successes int
		var alreadyUsed int
		var other []error

		wg.Add(concurrency)
		for range concurrency {
			go func() {
				defer wg.Done()
				_, err := p.RedeemRecoveryTokenState(ctx, raw)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					successes++
				case reasonOfRecoveryTokenErr(t, err) == recoverytoken.ErrTokenAlreadyRedeemed().Reason():
					alreadyUsed++
				default:
					other = append(other, err)
				}
			}()
		}
		wg.Wait()

		require.Empty(t, other)
		assert.Equal(t, 1, successes, "exactly one concurrent redemption may succeed")
		assert.Equal(t, concurrency-1, alreadyUsed)
	})

	t.Run("case=redeem after expiry", func(t *testing.T) {
		token, raw, err := issuer.Issue(id.ID, time.Now().UTC())
		require.NoError(t, err)
		token.TokenHMAC = raw
		token.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		require.NoError(t, p.CreateRecoveryTokenState(ctx, token))

		_, err = p.RedeemRecoveryTokenState(ctx, raw)
		require.Error(t, err)
		assert.Equal(t, recoverytoken.ErrTokenExpired().Reason(), reasonOfRecoveryTokenErr(t, err))

		stored, err := p.GetRecoveryTokenState(ctx, raw)
		require.NoError(t, err)
		assert.Equal(t, recoverytoken.StateExpired, stored.State, "expired token is lazily transitioned")
	})

	t.Run("case=old token is superseded after reissue", func(t *testing.T) {
		_, rawOld := issue(t)

		tokenNew, rawNew, err := issuer.Issue(id.ID, time.Now().UTC())
		require.NoError(t, err)
		tokenNew.TokenHMAC = rawNew
		require.NoError(t, p.ReissueRecoveryTokenState(ctx, tokenNew))

		_, err = p.RedeemRecoveryTokenState(ctx, rawOld)
		require.Error(t, err)
		assert.Equal(t, recoverytoken.ErrTokenSuperseded().Reason(), reasonOfRecoveryTokenErr(t, err))

		redeemed, err := p.RedeemRecoveryTokenState(ctx, rawNew)
		require.NoError(t, err)
		assert.Equal(t, tokenNew.ID, redeemed.ID)
	})

	t.Run("case=supersede all issued tokens of the identity", func(t *testing.T) {
		other := identity.NewIdentity(config.DefaultIdentityTraitsSchemaID)
		other.Traits = identity.Traits(`{"email":"recovery-token-state-other@ory.sh"}`)
		require.NoError(t, reg.IdentityManager().Create(ctx, other))

		token, raw, err := issuer.Issue(other.ID, time.Now().UTC())
		require.NoError(t, err)
		token.TokenHMAC = raw
		require.NoError(t, p.CreateRecoveryTokenState(ctx, token))

		require.NoError(t, p.SupersedeRecoveryTokenStates(ctx, other.ID))

		_, err = p.RedeemRecoveryTokenState(ctx, raw)
		require.Error(t, err)
		assert.Equal(t, recoverytoken.ErrTokenSuperseded().Reason(), reasonOfRecoveryTokenErr(t, err))
	})

	t.Run("case=truncated token is not found and never redeems", func(t *testing.T) {
		token, raw := issue(t)

		for _, candidate := range []string{raw[:len(raw)-1], raw[:1], "", raw + "0"} {
			_, err := p.RedeemRecoveryTokenState(ctx, candidate)
			require.Error(t, err)
			assert.Equal(t, recoverytoken.ErrTokenNotFound().Reason(), reasonOfRecoveryTokenErr(t, err), "candidate %q", candidate)
		}

		stored, err := p.GetRecoveryTokenState(ctx, raw)
		require.NoError(t, err)
		assert.Equal(t, recoverytoken.StateIssued, stored.State)
		assert.Equal(t, token.ID, stored.ID)
	})

	t.Run("case=unknown token", func(t *testing.T) {
		_, err := p.RedeemRecoveryTokenState(ctx, "00000000")
		require.Error(t, err)
		assert.Equal(t, recoverytoken.ErrTokenNotFound().Reason(), reasonOfRecoveryTokenErr(t, err))
	})

	t.Run("case=token of another identity is not affected by reissue", func(t *testing.T) {
		other := identity.NewIdentity(config.DefaultIdentityTraitsSchemaID)
		other.Traits = identity.Traits(`{"email":"recovery-token-state-third@ory.sh"}`)
		require.NoError(t, reg.IdentityManager().Create(ctx, other))

		tokenOther, rawOther, err := issuer.Issue(other.ID, time.Now().UTC())
		require.NoError(t, err)
		tokenOther.TokenHMAC = rawOther
		require.NoError(t, p.CreateRecoveryTokenState(ctx, tokenOther))

		tokenNew, rawNew, err := issuer.Issue(id.ID, time.Now().UTC())
		require.NoError(t, err)
		tokenNew.TokenHMAC = rawNew
		require.NoError(t, p.ReissueRecoveryTokenState(ctx, tokenNew))

		redeemed, err := p.RedeemRecoveryTokenState(ctx, rawOther)
		require.NoError(t, err)
		assert.Equal(t, tokenOther.ID, redeemed.ID)
	})
}
