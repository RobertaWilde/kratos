// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package password

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	"github.com/ory/herodot"
	"github.com/ory/x/httpx"
)

// hashPrefixLength is the number of hex characters of the password hash that
// are sent to the breach corpus in a range query (k-anonymity). The remaining
// suffix never leaves this process, so the upstream service — or anyone
// observing the traffic — never sees the full digest.
const hashPrefixLength = 5

// hashPrefix is the first hashPrefixLength hex characters of the password
// hash. It is the only part of the digest that is ever uploaded.
type hashPrefix string

// hashSuffix is the remainder of the hex-encoded password hash after the
// prefix. It is compared locally and must never appear in outbound requests.
type hashSuffix string

// splitDigest splits a hex-encoded password hash into the uploadable prefix
// and the local-only suffix.
func splitDigest(hexDigest string) (hashPrefix, hashSuffix) {
	return hashPrefix(hexDigest[:hashPrefixLength]), hashSuffix(hexDigest[hashPrefixLength:])
}

// suffixSet is the set of hash suffixes (with their breach counts) that the
// breach corpus returned for one shared prefix. The whole set is retained so
// that later lookups for the same prefix are answered locally without another
// round trip.
type suffixSet map[hashSuffix]int64

// lookup performs the local comparison step: the prefix matched a range
// upstream, and now the local-only suffix decides whether the password itself
// is in the corpus.
func (s suffixSet) lookup(suffix hashSuffix) (count int64, hit bool) {
	count, hit = s[suffix]
	return count, hit
}

// breachVerdict is the hit marker: the outcome of the prefix → suffix-set →
// hit pipeline for one full password hash. Confirmed verdicts are cached
// locally (keyed by the full hash, which never leaves the process) so that
// repeated checks of the same password need no further round trips.
type breachVerdict struct {
	// Hit is true if the password hash was found in the breach corpus and
	// the hit was confirmed by a fresh range query.
	Hit bool
	// Count is the confirmed number of breaches, meaningful only if Hit.
	Count int64
}

// parseSuffixSet parses a range-query response body ("SUFFIX:COUNT" lines)
// into a suffix set. Lines without a colon assume a count of one, because the
// upstream API sometimes omits it (see https://github.com/ory/kratos/issues/2145).
func parseSuffixSet(sc *bufio.Scanner) (suffixSet, error) {
	set := make(suffixSet)
	for sc.Scan() {
		result := strings.Split(strings.TrimSpace(sc.Text()), ":")
		if result[0] == "" {
			continue
		}
		count := int64(1)
		if len(result) == 2 {
			var err error
			count, err = strconv.ParseInt(strings.ReplaceAll(result[1], ",", ""), 10, 64)
			if err != nil {
				return nil, errors.WithStack(herodot.ErrUpstreamError().WithReasonf("Expected password hash to contain a count formatted as int but got: %s", result[1]))
			}
		}
		set[hashSuffix(result[0])] = count
	}
	// A read that fails after the response headers arrived (connection reset,
	// client timeout, truncated body) is as much a network failure as a failed
	// request, so it has to be classified as one to stay subject to
	// ignore_network_errors.
	if err := sc.Err(); err != nil {
		return nil, errors.Wrapf(ErrNetworkFailure, "unable to read the response body: %s", err)
	}
	return set, nil
}

// fetchSuffixSet performs the range query for a prefix. The request URL
// contains only the prefix — the full digest is never uploaded.
func (s *DefaultPasswordValidator) fetchSuffixSet(ctx context.Context, prefix hashPrefix, apiDNSName string) (suffixSet, error) {
	loc := fmt.Sprintf("https://%s/range/%s", apiDNSName, prefix)
	req, err := retryablehttp.NewRequestWithContext(ctx, "GET", loc, nil)
	if err != nil {
		return nil, err
	}
	res, err := s.reg.HTTPClient(ctx, httpx.ResilientClientWithConnectionTimeout(time.Second)).Do(req)
	if err != nil {
		return nil, errors.Wrapf(ErrNetworkFailure, "%s", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, errors.Wrapf(ErrUnexpectedStatusCode, "%d", res.StatusCode)
	}

	return parseSuffixSet(bufio.NewScanner(res.Body))
}

// suffixSetFor returns the suffix set for a prefix, serving it from the local
// cache when possible and otherwise fetching it once — concurrent misses for
// the same prefix are merged into a single round trip.
func (s *DefaultPasswordValidator) suffixSetFor(ctx context.Context, prefix hashPrefix, apiDNSName string) (suffixSet, error) {
	if set, ok := s.suffixSets.Get(string(prefix)); ok {
		return set, nil
	}
	v, err, _ := s.flights.Do("fetch:"+string(prefix), func() (any, error) {
		// Re-check inside the flight: a previous flight may have populated
		// the cache while this one was queued.
		if set, ok := s.suffixSets.Get(string(prefix)); ok {
			return set, nil
		}
		set, err := s.fetchSuffixSet(ctx, prefix, apiDNSName)
		if err != nil {
			return nil, err
		}
		s.suffixSets.SetWithTTL(string(prefix), set, int64(len(set)), hashCacheItemTTL)
		// ristretto applies sets asynchronously; wait so that the round-trip
		// merging guarantee (one fetch per prefix per TTL) actually holds for
		// immediately following lookups.
		s.suffixSets.Wait()
		return set, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(suffixSet), nil
}

// confirmHit re-queries the prefix with a fresh range request (bypassing the
// cached suffix set) and reports whether the hit reproduces. A hit that does
// not reproduce is a false positive — e.g. a stale or poisoned cache entry —
// and must not block the password.
func (s *DefaultPasswordValidator) confirmHit(ctx context.Context, prefix hashPrefix, suffix hashSuffix, apiDNSName string) (int64, bool, error) {
	v, err, _ := s.flights.Do("confirm:"+string(prefix), func() (any, error) {
		return s.fetchSuffixSet(ctx, prefix, apiDNSName)
	})
	if err != nil {
		return 0, false, err
	}
	fresh := v.(suffixSet)
	s.suffixSets.SetWithTTL(string(prefix), fresh, int64(len(fresh)), hashCacheItemTTL)
	s.suffixSets.Wait()
	count, hit := fresh.lookup(suffix)
	return count, hit, nil
}

// checkBreaches runs the full prefix → suffix-set → hit-marker pipeline for a
// hex-encoded password hash and returns the confirmed breach count (0 when
// the password is not known to be breached).
func (s *DefaultPasswordValidator) checkBreaches(ctx context.Context, hexDigest, apiDNSName string) (int64, error) {
	prefix, suffix := splitDigest(hexDigest)

	// Confirmed verdicts are cached locally by full hash; the cache key never
	// leaves the process.
	if verdict, ok := s.verdicts.Get(hexDigest); ok {
		if !verdict.Hit {
			return 0, nil
		}
		return verdict.Count, nil
	}

	set, err := s.suffixSetFor(ctx, prefix, apiDNSName)
	if err != nil {
		return 0, err
	}

	count, hit := set.lookup(suffix)
	if !hit {
		s.verdicts.SetWithTTL(hexDigest, breachVerdict{}, 1, hashCacheItemTTL)
		s.verdicts.Wait()
		return 0, nil
	}

	// A local hit is not enough: confirm it against a fresh range query to
	// rule out false positives before rejecting the password.
	count, confirmed, err := s.confirmHit(ctx, prefix, suffix, apiDNSName)
	if err != nil {
		return 0, err
	}
	if !confirmed {
		s.verdicts.SetWithTTL(hexDigest, breachVerdict{}, 1, hashCacheItemTTL)
		s.verdicts.Wait()
		return 0, nil
	}

	s.verdicts.SetWithTTL(hexDigest, breachVerdict{Hit: true, Count: count}, 1, hashCacheItemTTL)
	s.verdicts.Wait()
	return count, nil
}
