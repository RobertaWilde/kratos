// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"github.com/pkg/errors"
)

// State is the lifecycle state of a recovery token.
type State string

const (
	// StateIssued means the token was issued and has not been redeemed yet.
	StateIssued State = "issued"
	// StateRedeemed means the token was successfully redeemed exactly once.
	StateRedeemed State = "redeemed"
	// StateExpired means the token was not redeemed before its expiry.
	StateExpired State = "expired"
	// StateSuperseded means a newer token was reissued for the same user,
	// invalidating this one.
	StateSuperseded State = "superseded"
)

// Event is a state machine event applied to a recovery token.
type Event string

const (
	// EventRedeem redeems an issued token.
	EventRedeem Event = "redeem"
	// EventExpire expires an issued token.
	EventExpire Event = "expire"
	// EventReissue supersedes an issued token because a new token was issued
	// for the same user.
	EventReissue Event = "reissue"
)

// transitions is the complete redemption/reissue state machine. States that
// are not keys of this map are terminal.
var transitions = map[State]map[Event]State{
	StateIssued: {
		EventRedeem:  StateRedeemed,
		EventExpire:  StateExpired,
		EventReissue: StateSuperseded,
	},
}

// ErrInvalidTransition is returned when an event is applied to a state that
// has no transition for it.
var ErrInvalidTransition = errors.New("invalid recovery token state transition")

// Terminal reports whether the state is a terminal state of the state
// machine. Terminal states accept no further events.
func (s State) Terminal() bool {
	_, ok := transitions[s]
	return !ok
}

// Valid reports whether the state is a known state.
func (s State) Valid() bool {
	switch s {
	case StateIssued, StateRedeemed, StateExpired, StateSuperseded:
		return true
	}
	return false
}

// Next applies an event to the state and returns the resulting state. It
// returns ErrInvalidTransition if the event is not allowed in the current
// state.
func (s State) Next(e Event) (State, error) {
	if events, ok := transitions[s]; ok {
		if next, ok := events[e]; ok {
			return next, nil
		}
	}
	return "", errors.WithStack(ErrInvalidTransition)
}

// Can reports whether the event can be applied to the state.
func (s State) Can(e Event) bool {
	_, err := s.Next(e)
	return err == nil
}
