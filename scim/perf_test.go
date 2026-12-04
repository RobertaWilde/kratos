package scim_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/scim"
)

// scheduleEntryCount is the performance gate size from the task spec.
const scheduleEntryCount = 50_000

// perfBudget is the maximum allowed scheduling overhead for 50k entries,
// excluding storage writes and identity application.
const perfBudget = 200 * time.Millisecond

func buildPerfEntries(n int) []*scim.Entry {
	now := time.Now().UTC()
	entries := make([]*scim.Entry, n)
	for i := 0; i < n; i++ {
		entries[i] = &scim.Entry{
			ID:           uuid.Must(uuid.NewV4()),
			TenantID:     uuid.Must(uuid.NewV4()),
			BatchID:      uuid.Must(uuid.NewV4()),
			Seq:          i,
			DedupKey:     fmt.Sprintf("User:%08d@example.com", i),
			ResourceType: scim.ResourceUser,
			Payload:      []byte(`{"userName":"perf"}`),
			Status:       scim.StatusPending,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
	}
	return entries
}

// TestScheduleOverhead50k enforces the 200ms scheduling budget for 50k
// entries. The measured region is the pure scheduling core (BuildPlan) plus
// the per-entry state-machine transition; Store writes and the identity
// applier are outside the timer by construction. The best of three runs is
// used to dampen host scheduling noise on shared CI machines.
func TestScheduleOverhead50k(t *testing.T) {
	batch := &scim.Batch{ID: uuid.Must(uuid.NewV4()), Total: scheduleEntryCount}
	policy := scim.DefaultRetryPolicy()

	best := time.Hour
	for run := 0; run < 3; run++ {
		entries := buildPerfEntries(scheduleEntryCount) // setup excluded
		start := time.Now()
		plan, err := scim.BuildPlan(batch, entries, policy)
		require.NoError(t, err)
		require.Len(t, plan.Decisions, scheduleEntryCount)
		for _, decision := range plan.Decisions {
			require.NoError(t, scim.ApplyOutcome(decision.Entry,
				scim.Outcome{Status: scim.StatusApplied, IdentityID: uuid.Must(uuid.NewV4())}, start))
		}
		elapsed := time.Since(start)
		if elapsed < best {
			best = elapsed
		}
	}

	nsPerEntry := float64(best) / float64(scheduleEntryCount)
	t.Logf("50k entries schedule+transition best=%s (%.1f ns/entry, budget=%s)", best, nsPerEntry, perfBudget)
	assert.Lessf(t, best, perfBudget,
		"scheduling overhead %s for %d entries exceeds %s (%.0f ns/entry)", best, scheduleEntryCount, perfBudget, nsPerEntry)
}

// BenchmarkBuildPlan50k benchmarks the pure planning path only.
func BenchmarkBuildPlan50k(b *testing.B) {
	entries := buildPerfEntries(scheduleEntryCount)
	batch := &scim.Batch{ID: uuid.Must(uuid.NewV4()), Total: scheduleEntryCount}
	policy := scim.DefaultRetryPolicy()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plan, err := scim.BuildPlan(batch, entries, policy)
		if err != nil {
			b.Fatal(err)
		}
		if len(plan.Decisions) != scheduleEntryCount {
			b.Fatalf("unexpected plan size %d", len(plan.Decisions))
		}
	}
}

// BenchmarkStateTransitions50k benchmarks ApplyOutcome over a full batch.
func BenchmarkStateTransitions50k(b *testing.B) {
	now := time.Now().UTC()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		entries := buildPerfEntries(scheduleEntryCount)
		start := time.Now()
		for _, entry := range entries {
			if err := scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusApplied}, now); err != nil {
				b.Fatal(err)
			}
		}
		b.Logf("transition pass: %s", time.Since(start))
	}
}
