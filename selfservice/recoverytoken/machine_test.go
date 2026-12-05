// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"
)

// reasonOf extracts the herodot reason of an error. herodot's Is comparison
// ignores the reason, so reasons must be compared directly.
func reasonOf(t *testing.T, err error) string {
	t.Helper()
	var de *herodot.DefaultError
	require.ErrorAs(t, err, &de)
	return de.Reason()
}

func TestDecideRedemption(t *testing.T) {
	now := time.Now().UTC()

	t.Run("unknown token", func(t *testing.T) {
		require.Error(t, DecideRedemption(nil, now))
	})

	t.Run("issued and unexpired is redeemable", func(t *testing.T) {
		require.NoError(t, DecideRedemption(&Token{State: StateIssued, ExpiresAt: now.Add(time.Minute)}, now))
	})

	t.Run("issued but expired", func(t *testing.T) {
		require.Error(t, DecideRedemption(&Token{State: StateIssued, ExpiresAt: now.Add(-time.Minute)}, now))
		require.Error(t, DecideRedemption(&Token{State: StateIssued, ExpiresAt: now}, now))
	})

	t.Run("already redeemed", func(t *testing.T) {
		require.Error(t, DecideRedemption(&Token{State: StateRedeemed, ExpiresAt: now.Add(time.Minute)}, now))
	})

	t.Run("superseded after reissue", func(t *testing.T) {
		require.Error(t, DecideRedemption(&Token{State: StateSuperseded, ExpiresAt: now.Add(time.Minute)}, now))
	})

	t.Run("expired", func(t *testing.T) {
		require.Error(t, DecideRedemption(&Token{State: StateExpired, ExpiresAt: now.Add(time.Minute)}, now))
	})

	t.Run("distinct errors per terminal state", func(t *testing.T) {
		base := &Token{ExpiresAt: now.Add(time.Minute)}
		base.State = StateRedeemed
		assert.Equal(t, ErrTokenAlreadyRedeemed().Reason(), reasonOf(t, DecideRedemption(base, now)))
		base.State = StateSuperseded
		assert.Equal(t, ErrTokenSuperseded().Reason(), reasonOf(t, DecideRedemption(base, now)))
		base.State = StateExpired
		assert.Equal(t, ErrTokenExpired().Reason(), reasonOf(t, DecideRedemption(base, now)))
		assert.Equal(t, ErrTokenNotFound().Reason(), reasonOf(t, DecideRedemption(nil, now)))
	})
}

// TestRedemptionDecisionPerformance enforces the performance gate: 100k
// redemption decisions must complete in well under 300ms.
func TestRedemptionDecisionPerformance(t *testing.T) {
	const iterations = 100_000
	const budget = 300 * time.Millisecond

	now := time.Now().UTC()
	tokens := []*Token{
		nil,
		{State: StateIssued, ExpiresAt: now.Add(time.Hour)},
		{State: StateIssued, ExpiresAt: now.Add(-time.Hour)},
		{State: StateRedeemed, ExpiresAt: now.Add(time.Hour)},
		{State: StateSuperseded, ExpiresAt: now.Add(time.Hour)},
		{State: StateExpired, ExpiresAt: now.Add(time.Hour)},
	}

	start := time.Now()
	for k := 0; k < iterations; k++ {
		_ = DecideRedemption(tokens[k%len(tokens)], now)
	}
	elapsed := time.Since(start)

	t.Logf("%d redemption decisions took %s (budget %s)", iterations, elapsed, budget)
	require.Less(t, elapsed, budget, "redemption decision is too slow")
}

func BenchmarkDecideRedemption(b *testing.B) {
	now := time.Now().UTC()
	token := &Token{State: StateIssued, ExpiresAt: now.Add(time.Hour)}
	b.ReportAllocs()
	for b.Loop() {
		_ = DecideRedemption(token, now)
	}
}

func TestIssuer(t *testing.T) {
	now := time.Now().UTC()

	t.Run("default issuer satisfies the entropy floor", func(t *testing.T) {
		i, err := NewIssuer()
		require.NoError(t, err)
		assert.GreaterOrEqual(t, i.EntropyBits(), DefaultMinEntropyBits)
	})

	t.Run("six-digit numeric issuer is rejected", func(t *testing.T) {
		_, err := NewIssuer(WithLength(6))
		require.Error(t, err)
	})

	t.Run("weak configuration is rejected", func(t *testing.T) {
		_, err := NewIssuer(WithLength(2), WithMinEntropyBits(64))
		require.Error(t, err)
	})

	t.Run("issue produces an issued token with raw value", func(t *testing.T) {
		i, err := NewIssuer()
		require.NoError(t, err)
		identityID := uuid.Must(uuid.NewV4())
		token, raw, err := i.Issue(identityID, now)
		require.NoError(t, err)
		assert.Equal(t, StateIssued, token.State)
		assert.Equal(t, identityID, token.IdentityID)
		assert.Equal(t, now, token.IssuedAt)
		assert.True(t, token.ExpiresAt.After(token.IssuedAt))
		require.NoError(t, i.ValidateRawToken(raw))
		require.NoError(t, DecideRedemption(token, now))
	})

	t.Run("validate raw token rejects truncation and extension", func(t *testing.T) {
		i, err := NewIssuer()
		require.NoError(t, err)
		_, raw, err := i.Issue(uuid.Must(uuid.NewV4()), now)
		require.NoError(t, err)

		require.Error(t, i.ValidateRawToken(raw[:len(raw)-1]), "truncated token")
		require.Error(t, i.ValidateRawToken(raw+"0"), "extended token")
		require.Error(t, i.ValidateRawToken(""), "empty token")
	})

	t.Run("validate raw token rejects characters outside the alphabet", func(t *testing.T) {
		i, err := NewIssuer()
		require.NoError(t, err)
		require.Error(t, i.ValidateRawToken("1234567a"))
		require.Error(t, i.ValidateRawToken("1234567 "))
	})
}
