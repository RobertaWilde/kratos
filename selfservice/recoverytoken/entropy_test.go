// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEntropyBits(t *testing.T) {
	assert.InDelta(t, 19.93, EntropyBits(6, 10), 0.01, "six-digit numeric token")
	assert.InDelta(t, 26.58, EntropyBits(8, 10), 0.01, "eight-digit numeric token")
	assert.InDelta(t, 190.53, EntropyBits(32, 62), 0.01, "32-char alphanumeric token")
	assert.Zero(t, EntropyBits(0, 10))
	assert.Zero(t, EntropyBits(8, 1))
	assert.Zero(t, EntropyBits(8, 0))
}

func TestValidateEntropy(t *testing.T) {
	t.Run("six-digit numeric token is below the default floor", func(t *testing.T) {
		require.Error(t, ValidateEntropy(6, 10, DefaultMinEntropyBits))
	})

	t.Run("eight-digit numeric token satisfies the default floor", func(t *testing.T) {
		require.NoError(t, ValidateEntropy(8, 10, DefaultMinEntropyBits))
	})

	t.Run("token entropy validation", func(t *testing.T) {
		require.Error(t, ValidateTokenEntropy("123456", 10, DefaultMinEntropyBits))
		require.NoError(t, ValidateTokenEntropy("12345678", 10, DefaultMinEntropyBits))
	})

	t.Run("custom floor", func(t *testing.T) {
		require.NoError(t, ValidateEntropy(6, 10, 16))
		require.Error(t, ValidateEntropy(6, 10, 32))
	})
}
