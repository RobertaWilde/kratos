// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"math"
	"unicode/utf8"

	"github.com/pkg/errors"
)

// DefaultMinEntropyBits is the default lower bound on the entropy of a
// recovery token. A six-digit numeric token carries ~19.93 bits of entropy
// and therefore does NOT satisfy this bound; issuers must generate tokens
// with at least this much entropy (e.g. eight numeric digits, ~26.58 bits).
const DefaultMinEntropyBits = 20.0

// EntropyBits returns the entropy in bits of a uniformly random token of the
// given length drawn from an alphabet of the given size.
func EntropyBits(length, alphabetSize int) float64 {
	if length <= 0 || alphabetSize <= 1 {
		return 0
	}
	return float64(length) * math.Log2(float64(alphabetSize))
}

// TokenEntropyBits returns the entropy in bits of the given token, assuming
// it was uniformly drawn from an alphabet of the given size.
func TokenEntropyBits(token string, alphabetSize int) float64 {
	return EntropyBits(utf8.RuneCountInString(token), alphabetSize)
}

// ValidateEntropy returns ErrInsufficientEntropy if a token of the given
// length, drawn from an alphabet of the given size, does not meet the minimum
// entropy bound.
func ValidateEntropy(length, alphabetSize int, minBits float64) error {
	if EntropyBits(length, alphabetSize) < minBits {
		return errors.WithStack(ErrInsufficientEntropy())
	}
	return nil
}

// ValidateTokenEntropy returns ErrInsufficientEntropy if the given token does
// not meet the minimum entropy bound.
func ValidateTokenEntropy(token string, alphabetSize int, minBits float64) error {
	if TokenEntropyBits(token, alphabetSize) < minBits {
		return errors.WithStack(ErrInsufficientEntropy())
	}
	return nil
}
