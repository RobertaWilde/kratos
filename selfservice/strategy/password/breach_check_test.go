// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package password_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1" //#nosec G505 -- sha1 is used for k-anonymity
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/selfservice/strategy/password"
	"github.com/ory/kratos/text"
	"github.com/ory/x/contextx"
)

// sha1Hex returns the full uppercase hex SHA-1 of pw, i.e. the value that
// must never be uploaded to the breach corpus.
func sha1Hex(t *testing.T, pw string) string {
	t.Helper()
	//#nosec G401 -- sha1 is used for k-anonymity
	h := sha1.New()
	_, err := h.Write([]byte(pw))
	require.NoError(t, err)
	return fmt.Sprintf("%X", h.Sum(nil))
}

func randomPw(t *testing.T) string {
	t.Helper()
	pw := make([]byte, 10)
	_, err := rand.Read(pw)
	require.NoError(t, err)
	return fmt.Sprintf("%x", pw)
}

// respondFunc installs a responder on the fake client and returns a counter
// of upstream calls.
func respondFunc(fakeClient *fakeHttpClient, fn func(req *http.Request, calls int64) (*http.Response, error)) *atomic.Int64 {
	var calls atomic.Int64
	fakeClient.responder = func(req *http.Request) (*http.Response, error) {
		return fn(req, calls.Add(1))
	}
	return &calls
}

func okBody(body string) func(*http.Request) (*http.Response, error) {
	return func(req *http.Request) (*http.Response, error) {
		buffer := bytes.NewBufferString(body)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(buffer),
			ContentLength: int64(buffer.Len()),
			Request:       req,
		}, nil
	}
}

// TestBreachCheckNeverUploadsFullDigest asserts that whatever leaves the
// process contains only the hash prefix — never the full digest and never
// the suffix.
func TestBreachCheckNeverUploadsFullDigest(t *testing.T) {
	t.Parallel()

	_, base := pkg.NewFastRegistryWithMocks(t)
	s, fakeClient := newTestValidator(t, base)

	pw := randomPw(t)
	full := sha1Hex(t, pw)
	prefix, suffix := full[:5], full[5:]

	// The password is "breached", so both the range query and the
	// confirmation query happen — inspect every request of both.
	fakeClient.responder = okBody(fmt.Sprintf("%s:42", suffix))

	err := s.Validate(t.Context(), "", pw)
	require.ErrorIs(t, err, text.NewErrorValidationPasswordTooManyBreaches(42))

	urls := fakeClient.RequestedURLs()
	require.NotEmpty(t, urls)
	for _, u := range urls {
		assert.Contains(t, u, "/range/"+prefix, "request must query by prefix: %s", u)
		assert.NotContains(t, u, full, "full digest must never be uploaded: %s", u)
		assert.NotContains(t, u, suffix, "hash suffix must never be uploaded: %s", u)
	}
}

// TestBreachCheckPrefixHitSuffixMiss covers: the prefix matches a known range
// but none of the returned suffixes matches the password's suffix.
func TestBreachCheckPrefixHitSuffixMiss(t *testing.T) {
	t.Parallel()

	_, base := pkg.NewFastRegistryWithMocks(t)
	s, fakeClient := newTestValidator(t, base)

	pw := randomPw(t)
	other := sha1Hex(t, randomPw(t))[5:]

	fakeClient.responder = okBody(fmt.Sprintf("%s:100\n%s:3", other, sha1Hex(t, randomPw(t))[5:]))

	require.NoError(t, s.Validate(t.Context(), "", pw))
	// Exactly one round trip: the suffix set is cached afterwards and the
	// miss needs no confirmation.
	require.Len(t, fakeClient.RequestedURLs(), 1)
	require.NoError(t, s.Validate(t.Context(), "", pw))
	require.Len(t, fakeClient.RequestedURLs(), 1)
}

// TestBreachCheckEmptyPassword covers: empty passwords are rejected by the
// length policy before any range query is issued.
func TestBreachCheckEmptyPassword(t *testing.T) {
	t.Parallel()

	_, base := pkg.NewFastRegistryWithMocks(t)
	s, fakeClient := newTestValidator(t, base)

	fakeClient.responder = okBody("")

	require.ErrorIs(t, s.Validate(t.Context(), "", ""), text.NewErrorValidationPasswordMinLength(8, 0))
	require.Empty(t, fakeClient.RequestedURLs(), "empty password must not trigger a range query")
}

// TestBreachCheckMultipleSuffixesSamePrefix covers: a range response carries
// many suffixes for the shared prefix and only the exact suffix match counts.
func TestBreachCheckMultipleSuffixesSamePrefix(t *testing.T) {
	t.Parallel()

	t.Run("case=own suffix among many matches", func(t *testing.T) {
		t.Parallel()

		_, base := pkg.NewFastRegistryWithMocks(t)
		s, fakeClient := newTestValidator(t, base)

		pw := randomPw(t)
		suffix := sha1Hex(t, pw)[5:]
		body := strings.Join([]string{
			sha1Hex(t, randomPw(t))[5:] + ":11",
			suffix + ":7",
			sha1Hex(t, randomPw(t))[5:] + ":9001",
		}, "\n")
		fakeClient.responder = okBody(body)

		// The count of the own suffix — not any other entry — decides.
		require.ErrorIs(t, s.Validate(t.Context(), "", pw), text.NewErrorValidationPasswordTooManyBreaches(7))
	})

	t.Run("case=many matches but none is the own suffix", func(t *testing.T) {
		t.Parallel()

		_, base := pkg.NewFastRegistryWithMocks(t)
		s, fakeClient := newTestValidator(t, base)

		body := strings.Join([]string{
			sha1Hex(t, randomPw(t))[5:] + ":11",
			sha1Hex(t, randomPw(t))[5:] + ":7",
			sha1Hex(t, randomPw(t))[5:] + ":9001",
		}, "\n")
		fakeClient.responder = okBody(body)

		require.NoError(t, s.Validate(t.Context(), "", randomPw(t)))
	})
}

// TestBreachCheckFalsePositiveConfirmation covers the confirmation flow: a
// local hit is re-checked with a fresh range query and only acted on when the
// hit reproduces.
func TestBreachCheckFalsePositiveConfirmation(t *testing.T) {
	t.Parallel()

	t.Run("case=hit that does not reproduce is a false positive", func(t *testing.T) {
		t.Parallel()

		_, base := pkg.NewFastRegistryWithMocks(t)
		s, fakeClient := newTestValidator(t, base)

		pw := randomPw(t)
		suffix := sha1Hex(t, pw)[5:]
		calls := respondFunc(fakeClient, func(req *http.Request, n int64) (*http.Response, error) {
			if n == 1 {
				return okBody(suffix + ":42")(req)
			}
			// The fresh confirmation query no longer contains the suffix:
			// the first hit was a false positive.
			return okBody(sha1Hex(t, randomPw(t))[5:] + ":1")(req)
		})

		require.NoError(t, s.Validate(t.Context(), "", pw))
		require.EqualValues(t, 2, calls.Load(), "expected a range query plus one confirmation query")
	})

	t.Run("case=hit that reproduces is confirmed", func(t *testing.T) {
		t.Parallel()

		_, base := pkg.NewFastRegistryWithMocks(t)
		s, fakeClient := newTestValidator(t, base)

		pw := randomPw(t)
		suffix := sha1Hex(t, pw)[5:]
		calls := respondFunc(fakeClient, func(req *http.Request, _ int64) (*http.Response, error) {
			return okBody(suffix + ":42")(req)
		})

		require.ErrorIs(t, s.Validate(t.Context(), "", pw), text.NewErrorValidationPasswordTooManyBreaches(42))
		require.EqualValues(t, 2, calls.Load(), "expected a range query plus one confirmation query")

		// The confirmed verdict is cached: no further round trips.
		require.ErrorIs(t, s.Validate(t.Context(), "", pw), text.NewErrorValidationPasswordTooManyBreaches(42))
		require.EqualValues(t, 2, calls.Load())
	})

	t.Run("case=confirmation failure degrades gracefully when ignoreNetworkErrors is set", func(t *testing.T) {
		t.Parallel()

		_, base := pkg.NewFastRegistryWithMocks(t)
		s, fakeClient := newTestValidator(t, base)

		pw := randomPw(t)
		suffix := sha1Hex(t, pw)[5:]
		respondFunc(fakeClient, func(req *http.Request, n int64) (*http.Response, error) {
			if n == 1 {
				return okBody(suffix + ":42")(req)
			}
			return nil, assert.AnError
		})

		ctx := contextx.WithConfigValue(t.Context(), config.ViperKeyIgnoreNetworkErrors, true)
		require.NoError(t, s.Validate(ctx, "", pw))
	})

	t.Run("case=confirmation failure surfaces when ignoreNetworkErrors is not set", func(t *testing.T) {
		t.Parallel()

		_, base := pkg.NewFastRegistryWithMocks(t)
		s, fakeClient := newTestValidator(t, base)

		pw := randomPw(t)
		suffix := sha1Hex(t, pw)[5:]
		respondFunc(fakeClient, func(req *http.Request, n int64) (*http.Response, error) {
			if n == 1 {
				return okBody(suffix + ":42")(req)
			}
			return nil, assert.AnError
		})

		ctx := contextx.WithConfigValue(t.Context(), config.ViperKeyIgnoreNetworkErrors, false)
		require.ErrorIs(t, s.Validate(ctx, "", pw), password.ErrNetworkFailure)
	})
}

// TestBreachCheckConcurrentSamePrefix verifies that concurrent range queries
// for the same prefix are merged into a single round trip.
func TestBreachCheckConcurrentSamePrefix(t *testing.T) {
	t.Parallel()

	_, base := pkg.NewFastRegistryWithMocks(t)
	s, fakeClient := newTestValidator(t, base)

	pw := randomPw(t)
	calls := respondFunc(fakeClient, func(req *http.Request, _ int64) (*http.Response, error) {
		// Slow the upstream down so the goroutines actually overlap.
		time.Sleep(20 * time.Millisecond)
		return okBody(sha1Hex(t, randomPw(t))[5:] + ":1")(req)
	})

	const goroutines = 32
	var wg sync.WaitGroup
	errs := make([]error, goroutines)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.Validate(t.Context(), "", pw)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, calls.Load(), "concurrent checks for one prefix must merge into one round trip")
}

// TestBreachCheckMergesRoundTrips is the performance gate: 10k checks must
// complete in under 2s because repeated checks are served from the cached
// suffix sets and confirmed verdicts instead of fresh round trips.
func TestBreachCheckMergesRoundTrips(t *testing.T) {
	t.Parallel()

	_, base := pkg.NewFastRegistryWithMocks(t)
	s, fakeClient := newTestValidator(t, base)

	const distinct = 100
	const breached = 10
	const checks = 10000

	passwords := make([]string, distinct)
	for i := range passwords {
		passwords[i] = randomPw(t)
	}
	// The first `breached` passwords are in the corpus: the upstream body for
	// their prefix contains their suffix.
	bodies := make(map[string]string) // prefix -> response body
	for i, pw := range passwords {
		full := sha1Hex(t, pw)
		if i < breached {
			bodies[full[:5]] += full[5:] + ":25\n"
		}
	}

	var calls atomic.Int64
	fakeClient.responder = func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		// Simulate upstream latency: without round-trip merging this alone
		// would already blow the 2s budget (10k x 1ms = 10s).
		time.Sleep(time.Millisecond)
		prefix := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
		return okBody(bodies[prefix])(req)
	}

	start := time.Now()
	for i := 0; i < checks; i++ {
		err := s.Validate(t.Context(), "", passwords[i%distinct])
		if i%distinct < breached {
			require.ErrorIs(t, err, text.NewErrorValidationPasswordTooManyBreaches(25))
		} else {
			require.NoError(t, err)
		}
	}
	elapsed := time.Since(start)

	t.Logf("%d checks in %s with %d upstream requests", checks, elapsed, calls.Load())
	require.Less(t, elapsed, 2*time.Second, "10k checks must stay below 2s")
	// Each distinct prefix costs one range query, each breached password one
	// confirmation query — everything else must be served locally.
	require.LessOrEqual(t, calls.Load(), int64(distinct+breached),
		"round trips must be merged: got %d requests for %d checks", calls.Load(), checks)
}
