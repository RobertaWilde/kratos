// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"context"

	"github.com/gofrs/uuid"
)

type (
	// Persister persists recovery token states. Redemption and reissue must
	// be atomic: a token can be redeemed at most once, even under concurrent
	// submissions, and reissuing must invalidate all previously issued tokens
	// of the user in the same transaction that creates the new token.
	Persister interface {
		// CreateRecoveryTokenState stores a newly issued token. The raw token
		// in TokenHMAC is HMACed before it is stored.
		CreateRecoveryTokenState(ctx context.Context, token *Token) error
		// RedeemRecoveryTokenState atomically transitions the token matching
		// the raw token from StateIssued to StateRedeemed. It returns
		// ErrTokenNotFound, ErrTokenAlreadyRedeemed, ErrTokenExpired, or
		// ErrTokenSuperseded if the token cannot be redeemed.
		RedeemRecoveryTokenState(ctx context.Context, rawToken string) (*Token, error)
		// SupersedeRecoveryTokenStates atomically transitions all issued
		// tokens of the identity to StateSuperseded.
		SupersedeRecoveryTokenStates(ctx context.Context, identityID uuid.UUID) error
		// ReissueRecoveryTokenState atomically supersedes all issued tokens
		// of the identity and stores the new token in one transaction.
		ReissueRecoveryTokenState(ctx context.Context, token *Token) error
		// GetRecoveryTokenState returns the token matching the raw token.
		GetRecoveryTokenState(ctx context.Context, rawToken string) (*Token, error)
	}

	// PersistenceProvider provides the recovery token state persister.
	PersistenceProvider interface {
		RecoveryTokenStatePersister() Persister
	}
)
