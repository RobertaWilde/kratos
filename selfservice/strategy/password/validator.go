// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package password

import (
	"context"
	"crypto/sha1" //#nosec G505 -- sha1 is used for k-anonymity
	"fmt"
	"strings"
	"time"

	"github.com/ory/kratos/text"

	"github.com/arbovm/levenshtein"
	"github.com/dgraph-io/ristretto/v2"
	"github.com/pkg/errors"
	"golang.org/x/sync/singleflight"

	"github.com/ory/herodot"
	"github.com/ory/kratos/driver/config"
	"github.com/ory/x/httpx"
	"github.com/ory/x/otelx"
)

const hashCacheItemTTL = time.Hour

// maxIdentifierSimilarityCheckLength bounds the operands of the O(n·m)
// identifier-similarity check to keep its worst-case cost constant. Real
// identifiers (emails, usernames) and passwords are far shorter than this, so
// legitimate flows are unaffected, while oversized operands are skipped to keep
// the check's cost bounded. The bound is checked on the raw byte length as a
// cheap pre-filter and again on the case-folded operands, since lowercasing can
// expand an operand (e.g. Turkish dotted I).
const maxIdentifierSimilarityCheckLength = 256

// Validator implements a validation strategy for passwords. One example is that the password
// has to have at least 6 characters and at least one lower and one uppercase password.
type Validator interface {
	// Validate returns nil if the password is passing the validation strategy and an error otherwise. If a validation error
	// occurs, a regular error will be returned. If some other type of error occurs (e.g. HTTP request failed), an error
	// of type *herodot.DefaultError will be returned.
	Validate(ctx context.Context, identifier, password string) error
}

type ValidationProvider interface {
	PasswordValidator() Validator
}

var (
	_                       Validator = new(DefaultPasswordValidator)
	ErrNetworkFailure                 = herodot.ErrUpstreamError().WithError("Leaked password server unavailable").WithReasonf("Unable to check if password has been leaked because an unexpected network error occurred")
	ErrUnexpectedStatusCode           = herodot.ErrUpstreamError().WithError("Leaked password server unavailable").WithReasonf("Unexpected status code from haveibeenpwned.com")
)

// DefaultPasswordValidator implements Validator. It is based on best
// practices as defined in the following blog posts:
//
// - https://www.troyhunt.com/passwords-evolved-authentication-guidance-for-the-modern-era/
// - https://www.microsoft.com/en-us/research/wp-content/uploads/2016/06/Microsoft_Password_Guidance-1.pdf
//
// Additionally passwords are being checked against Troy Hunt's
// [haveibeenpwnd](https://haveibeenpwned.com/API/v2#SearchingPwnedPasswordsByRange) service to check if the
// password has been breached in a previous data leak using k-anonymity.
//
// The breach check never uploads the full password hash. It follows a
// prefix → suffix-set → hit-marker pipeline:
//
//  1. only the first hashPrefixLength hex characters of the hash (the
//     prefix) are sent to the range endpoint,
//  2. the returned suffix set is compared locally against the remaining
//     suffix, which never leaves this process,
//  3. a local hit is confirmed with a fresh range query before it is
//     acted on, so stale or poisoned cache entries (false positives) do
//     not block legitimate passwords.
type DefaultPasswordValidator struct {
	reg validatorDependencies

	// suffixSets caches the suffix set returned for each queried prefix, so
	// repeated checks sharing a prefix merge into a single round trip per
	// TTL window.
	suffixSets *ristretto.Cache[string, suffixSet]
	// verdicts caches confirmed hit markers keyed by the full hash. The
	// full hash is only ever used as a local cache key and is never sent
	// anywhere.
	verdicts *ristretto.Cache[string, breachVerdict]
	// flights merges concurrent range queries for the same prefix into one
	// upstream request.
	flights singleflight.Group

	minIdentifierPasswordDist            int
	maxIdentifierPasswordSubstrThreshold float32
}

type validatorDependencies interface {
	config.Provider
	httpx.ClientProvider
}

func NewDefaultPasswordValidatorStrategy(reg validatorDependencies) (*DefaultPasswordValidator, error) {
	suffixSets, err := ristretto.NewCache(&ristretto.Config[string, suffixSet]{
		NumCounters:        10 * 10000,      // track ~10k prefixes
		MaxCost:            2 * 1000 * 1000, // total number of cached suffix entries (~2.5k average-sized prefix sets)
		BufferItems:        64,
		IgnoreInternalCost: true,
	})
	// sanity check - this should never happen unless above configuration variables are invalid
	if err != nil {
		return nil, errors.Wrap(err, "error while setting up validator cache")
	}
	verdicts, err := ristretto.NewCache(&ristretto.Config[string, breachVerdict]{
		NumCounters:        10 * 10000,
		MaxCost:            100 * 10000, // confirmed verdicts for up to 1M distinct password hashes
		BufferItems:        64,
		IgnoreInternalCost: true,
	})
	// sanity check - this should never happen unless above configuration variables are invalid
	if err != nil {
		return nil, errors.Wrap(err, "error while setting up validator cache")
	}
	return &DefaultPasswordValidator{
		reg:                       reg,
		suffixSets:                suffixSets,
		verdicts:                  verdicts,
		minIdentifierPasswordDist: 5, maxIdentifierPasswordSubstrThreshold: 0.5,
	}, nil
}

func b20(src []byte) string {
	return fmt.Sprintf("%X", src)
}

// code inspired by https://rosettacode.org/wiki/Longest_Common_Substring#Go
func lcsLength(a, b string) int {
	lengths := make([]int, len(a)*len(b))
	greatestLength := 0
	for i, x := range a {
		for j, y := range b {
			if x == y {
				curr := 1
				if i != 0 && j != 0 {
					curr = lengths[(i-1)*len(b)+j-1] + 1
				}

				if curr > greatestLength {
					greatestLength = curr
				}
				lengths[i*len(b)+j] = curr
			}
		}
	}
	return greatestLength
}

func (s *DefaultPasswordValidator) Validate(ctx context.Context, identifier, password string) error {
	return otelx.WithSpan(ctx, "password.DefaultPasswordValidator.Validate", func(ctx context.Context) error {
		return s.validate(ctx, identifier, password)
	})
}

func (s *DefaultPasswordValidator) validate(ctx context.Context, identifier, password string) error {
	passwordPolicyConfig := s.reg.Config().PasswordPolicyConfig(ctx)

	//nolint:gosec // disable G115
	if len(password) < int(passwordPolicyConfig.MinPasswordLength) {
		//nolint:gosec // disable G115
		return text.NewErrorValidationPasswordMinLength(int(passwordPolicyConfig.MinPasswordLength), len(password))
	}

	if passwordPolicyConfig.IdentifierSimilarityCheckEnabled && len(identifier) > 0 &&
		len(identifier) <= maxIdentifierSimilarityCheckLength &&
		len(password) <= maxIdentifierSimilarityCheckLength {
		compIdentifier, compPassword := strings.ToLower(identifier), strings.ToLower(password)
		// Case-folding can expand an operand, so re-check the folded lengths
		// before running the O(n·m) comparison.
		if len(compIdentifier) <= maxIdentifierSimilarityCheckLength &&
			len(compPassword) <= maxIdentifierSimilarityCheckLength {
			dist := levenshtein.Distance(compIdentifier, compPassword)
			lcs := float32(lcsLength(compIdentifier, compPassword)) / float32(len(compPassword))
			if dist < s.minIdentifierPasswordDist || lcs > s.maxIdentifierPasswordSubstrThreshold {
				return text.NewErrorValidationPasswordIdentifierTooSimilar()
			}
		}
	}

	if !passwordPolicyConfig.HaveIBeenPwnedEnabled {
		return nil
	}

	//#nosec G401 -- sha1 is used for k-anonymity
	h := sha1.New()
	if _, err := h.Write([]byte(password)); err != nil {
		return err
	}
	hpw := h.Sum(nil)

	c, err := s.checkBreaches(ctx, b20(hpw), passwordPolicyConfig.HaveIBeenPwnedHost)
	if (errors.Is(err, ErrNetworkFailure) || errors.Is(err, ErrUnexpectedStatusCode)) && passwordPolicyConfig.IgnoreNetworkErrors {
		return nil
	} else if err != nil {
		return err
	}

	//nolint:gosec // disable G115
	if c > int64(s.reg.Config().PasswordPolicyConfig(ctx).MaxBreaches) {
		return text.NewErrorValidationPasswordTooManyBreaches(c)
	}

	return nil
}
