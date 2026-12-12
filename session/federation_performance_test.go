package session_test

import (
	"math"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
)

func percentileLatency(latencies []time.Duration, percentile float64) time.Duration {
	sorted := append([]time.Duration(nil), latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(math.Ceil(percentile*float64(len(sorted)))) - 1
	if index < 0 {
		return sorted[0]
	}
	if index >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	return sorted[index]
}

func TestSessionValidationP99BelowTwentyMilliseconds(t *testing.T) {
	if testing.Short() {
		t.Skip("P99 latency gate is a non-short performance test")
	}

	ctx := t.Context()
	conf, reg := pkg.NewFastRegistryWithMocks(t)
	testhelpers.SetDefaultIdentitySchema(conf, "file://./stub/fake-session.schema.json")
	sess := testhelpers.CreateSession(t, reg)

	newRequest := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/sessions/whoami", nil)
		req.Header.Set("X-Session-Token", sess.Token)
		return req.WithContext(ctx)
	}

	for i := 0; i < 25; i++ {
		require.NoError(t, reg.SessionManager().SessionActiveForRequest(ctx, newRequest()))
	}

	latencies := make([]time.Duration, 0, 300)
	for i := 0; i < 300; i++ {
		start := time.Now()
		require.NoError(t, reg.SessionManager().SessionActiveForRequest(ctx, newRequest()))
		latencies = append(latencies, time.Since(start))
	}

	p50 := percentileLatency(latencies, 0.50)
	p99 := percentileLatency(latencies, 0.99)
	p999 := percentileLatency(latencies, 0.999)
	t.Logf("session validation latency p50=%s p99=%s p999=%s", p50, p99, p999)
	require.Less(t, p99, 20*time.Millisecond, "session validation P99 must stay below 20ms")
}
