// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStateTransitions(t *testing.T) {
	t.Run("issued can be redeemed, expired, and superseded", func(t *testing.T) {
		for event, expected := range map[Event]State{
			EventRedeem:  StateRedeemed,
			EventExpire:  StateExpired,
			EventReissue: StateSuperseded,
		} {
			next, err := StateIssued.Next(event)
			require.NoError(t, err)
			assert.Equal(t, expected, next)
		}
	})

	t.Run("terminal states accept no events", func(t *testing.T) {
		for _, state := range []State{StateRedeemed, StateExpired, StateSuperseded} {
			assert.True(t, state.Terminal())
			for _, event := range []Event{EventRedeem, EventExpire, EventReissue} {
				_, err := state.Next(event)
				require.ErrorIs(t, err, ErrInvalidTransition, "state %s must not accept event %s", state, event)
				assert.False(t, state.Can(event))
			}
		}
	})

	t.Run("issued is not terminal", func(t *testing.T) {
		assert.False(t, StateIssued.Terminal())
	})

	t.Run("unknown state is terminal and invalid", func(t *testing.T) {
		assert.True(t, State("bogus").Terminal())
		assert.False(t, State("bogus").Valid())
		assert.True(t, StateIssued.Valid())
	})

	t.Run("double redeem is rejected by the state machine", func(t *testing.T) {
		next, err := StateIssued.Next(EventRedeem)
		require.NoError(t, err)
		_, err = next.Next(EventRedeem)
		require.ErrorIs(t, err, ErrInvalidTransition)
	})
}
