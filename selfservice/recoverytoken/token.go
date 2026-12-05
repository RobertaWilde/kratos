// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package recoverytoken implements single-use recovery (reset) tokens with a
// configurable entropy lower bound and an explicit redemption/reissue state
// machine. Every token is a row in the token-user-issued_at-state table
// (identity_recovery_token_states); redemption is an atomic, guarded
// transition from StateIssued to StateRedeemed, and reissuing supersedes all
// previously issued tokens of a user in the same transaction.
package recoverytoken

import (
	"context"
	"database/sql"
	"time"

	"github.com/gofrs/uuid"
)

// Token is a single-use recovery (reset) token. Every token is exactly one
// row in the token-user-issued_at-state table: the (HMACed) token value, the
// user it was issued to, the moment it was issued, and its lifecycle state.
type Token struct {
	// ID represents the token's unique ID.
	ID uuid.UUID `json:"id" db:"id" faker:"-"`

	// TokenHMAC is the HMACed value of the raw token. The raw token is never
	// stored.
	TokenHMAC string `json:"-" db:"token"`

	// IdentityID is the user the token was issued to.
	IdentityID uuid.UUID `json:"identity_id" db:"identity_id" faker:"-"`

	// State is the lifecycle state of the token.
	State State `json:"state" db:"state" faker:"-"`

	// IssuedAt is the time (UTC) when the token was issued.
	IssuedAt time.Time `json:"issued_at" db:"issued_at" faker:"time_type"`

	// ExpiresAt is the time (UTC) when the token expires.
	ExpiresAt time.Time `json:"expires_at" db:"expires_at" faker:"time_type"`

	// UsedAt is the time (UTC) when the token was redeemed, or NULL.
	UsedAt sql.NullTime `json:"-" db:"used_at" faker:"-"`

	// CreatedAt is a helper struct field for gobuffalo.pop.
	CreatedAt time.Time `json:"-" faker:"-" db:"created_at"`
	// UpdatedAt is a helper struct field for gobuffalo.pop.
	UpdatedAt time.Time `json:"-" faker:"-" db:"updated_at"`

	// NID is a helper struct field for gobuffalo.pop.
	NID uuid.UUID `json:"-" faker:"-" db:"nid"`
}

func (Token) TableName(ctx context.Context) string {
	return "identity_recovery_token_states"
}
