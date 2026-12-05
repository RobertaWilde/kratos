// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"time"
	"unicode/utf8"

	"github.com/gofrs/uuid"
	"github.com/pkg/errors"

	"github.com/ory/x/randx"

	"github.com/ory/kratos/x"
)

// DecideRedemption is the pure redemption decision of the state machine.
// Given a token record (or nil if the token is unknown) and the current time,
// it reports whether the token may be redeemed, and if not, why. It performs
// no I/O and is safe for concurrent use.
//
// The decision mirrors the atomic redemption performed by the persister:
// only a token in StateIssued that has not yet expired may be redeemed.
func DecideRedemption(t *Token, now time.Time) error {
	if t == nil {
		return errors.WithStack(ErrTokenNotFound())
	}
	switch t.State {
	case StateRedeemed:
		return errors.WithStack(ErrTokenAlreadyRedeemed())
	case StateSuperseded:
		return errors.WithStack(ErrTokenSuperseded())
	case StateExpired:
		return errors.WithStack(ErrTokenExpired())
	case StateIssued:
		if !t.ExpiresAt.After(now) {
			return errors.WithStack(ErrTokenExpired())
		}
		return nil
	}
	return errors.WithStack(ErrTokenNotFound())
}

// Issuer issues recovery tokens with a guaranteed entropy lower bound.
type Issuer struct {
	alphabet       []rune
	length         int
	minEntropyBits float64
	ttl            time.Duration
}

// IssuerOption configures an Issuer.
type IssuerOption func(*Issuer)

// WithAlphabet sets the alphabet tokens are drawn from.
func WithAlphabet(alphabet []rune) IssuerOption {
	return func(i *Issuer) { i.alphabet = alphabet }
}

// WithLength sets the token length in runes.
func WithLength(length int) IssuerOption {
	return func(i *Issuer) { i.length = length }
}

// WithMinEntropyBits sets the entropy lower bound. Tokens (and issuer
// configurations) below this bound are rejected.
func WithMinEntropyBits(bits float64) IssuerOption {
	return func(i *Issuer) { i.minEntropyBits = bits }
}

// WithTTL sets the token time-to-live.
func WithTTL(ttl time.Duration) IssuerOption {
	return func(i *Issuer) { i.ttl = ttl }
}

// NewIssuer returns an Issuer. It fails if the configured alphabet and length
// do not meet the entropy lower bound, making it impossible to construct an
// issuer that emits weak tokens (such as six-digit numeric tokens under the
// default bound).
func NewIssuer(opts ...IssuerOption) (*Issuer, error) {
	i := &Issuer{
		alphabet:       randx.Numeric,
		length:         8,
		minEntropyBits: DefaultMinEntropyBits,
		ttl:            time.Hour,
	}
	for _, opt := range opts {
		opt(i)
	}
	if err := ValidateEntropy(i.length, len(i.alphabet), i.minEntropyBits); err != nil {
		return nil, errors.Wrapf(err, "token of %d chars from an alphabet of %d runes provides %.2f bits of entropy, but %.2f bits are required",
			i.length, len(i.alphabet), EntropyBits(i.length, len(i.alphabet)), i.minEntropyBits)
	}
	return i, nil
}

// EntropyBits returns the entropy in bits of tokens produced by this issuer.
func (i *Issuer) EntropyBits() float64 {
	return EntropyBits(i.length, len(i.alphabet))
}

// Issue generates a new raw token and its persistable record in StateIssued.
// The raw token is returned to the caller (e.g. to be sent to the user); only
// its HMAC is ever stored.
func (i *Issuer) Issue(identityID uuid.UUID, now time.Time) (token *Token, raw string, err error) {
	raw = randx.MustString(i.length, i.alphabet)
	now = now.UTC()
	return &Token{
		ID:         x.NewUUID(),
		IdentityID: identityID,
		State:      StateIssued,
		IssuedAt:   now,
		ExpiresAt:  now.Add(i.ttl),
	}, raw, nil
}

// ValidateRawToken checks that a user-supplied raw token has the exact shape
// this issuer produces: exact length, alphabet membership, and the entropy
// lower bound. Truncated, extended, or otherwise malformed tokens are
// rejected before they ever reach the persister.
func (i *Issuer) ValidateRawToken(raw string) error {
	if utf8.RuneCountInString(raw) != i.length {
		return errors.WithStack(ErrTokenMalformed())
	}
	for _, r := range raw {
		found := false
		for _, a := range i.alphabet {
			if r == a {
				found = true
				break
			}
		}
		if !found {
			return errors.WithStack(ErrTokenMalformed())
		}
	}
	if err := ValidateTokenEntropy(raw, len(i.alphabet), i.minEntropyBits); err != nil {
		return errors.WithStack(ErrTokenMalformed())
	}
	return nil
}
