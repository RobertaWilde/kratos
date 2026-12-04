package scim_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/scim"
)

func TestEntryStatusOnlyThreeValues(t *testing.T) {
	for _, status := range []scim.EntryStatus{scim.StatusPending, scim.StatusApplied, scim.StatusFailed} {
		assert.True(t, status.Valid(), string(status))
	}
	for _, invalid := range []scim.EntryStatus{"", "PENDING", "done", "running", "applied "} {
		assert.False(t, invalid.Valid(), string(invalid))
	}
}

func TestApplyOutcomeTransitions(t *testing.T) {
	now := time.Now().UTC()
	newEntry := func(status scim.EntryStatus) *scim.Entry {
		return &scim.Entry{ID: uuid.Must(uuid.NewV4()), Status: status}
	}

	t.Run("pending to applied", func(t *testing.T) {
		entry := newEntry(scim.StatusPending)
		require.NoError(t, scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusApplied, IdentityID: uuid.Must(uuid.NewV4())}, now))
		assert.Equal(t, scim.StatusApplied, entry.Status)
		assert.Equal(t, 1, entry.Attempts)
		assert.NotEqual(t, uuid.Nil, entry.AppliedIdentityID)
	})

	t.Run("pending to failed carries classification", func(t *testing.T) {
		entry := newEntry(scim.StatusPending)
		failure := scim.NewSyncError(scim.FailureGroupCrossTenant, "group_cross_tenant", scim.ErrGroupCrossTenant)
		require.NoError(t, scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusFailed, Failure: failure}, now))
		assert.Equal(t, scim.StatusFailed, entry.Status)
		assert.Equal(t, scim.FailureGroupCrossTenant, entry.FailureCategory)
		assert.Equal(t, "group_cross_tenant", entry.FailureCode)
		assert.Equal(t, 1, entry.Attempts)
	})

	t.Run("failed retry to applied clears failure", func(t *testing.T) {
		entry := newEntry(scim.StatusFailed)
		entry.Attempts = 2
		entry.FailureCategory = scim.FailureTransient
		entry.FailureMessage = "old error"
		require.NoError(t, scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusApplied, IdentityID: uuid.Must(uuid.NewV4())}, now))
		assert.Equal(t, scim.StatusApplied, entry.Status)
		assert.Equal(t, 3, entry.Attempts)
		assert.Empty(t, entry.FailureCategory)
		assert.Empty(t, entry.FailureMessage)
	})

	t.Run("applied replay is idempotent no-op", func(t *testing.T) {
		identityID := uuid.Must(uuid.NewV4())
		entry := newEntry(scim.StatusApplied)
		entry.Attempts = 1
		entry.AppliedIdentityID = identityID
		before := entry.UpdatedAt
		time.Sleep(2 * time.Millisecond)
		require.NoError(t, scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusApplied}, now.Add(time.Hour)))
		assert.Equal(t, 1, entry.Attempts)
		assert.Equal(t, identityID, entry.AppliedIdentityID)
		assert.True(t, entry.UpdatedAt.After(before) || entry.UpdatedAt.Equal(before))
	})

	t.Run("applied cannot move to failed", func(t *testing.T) {
		entry := newEntry(scim.StatusApplied)
		err := scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusFailed, Failure: scim.NewSyncError(scim.FailureInternal, "x", nil)}, now)
		require.ErrorIs(t, err, scim.ErrIllegalTransition)
		assert.Equal(t, scim.StatusApplied, entry.Status)
	})

	t.Run("pending outcome rejected", func(t *testing.T) {
		entry := newEntry(scim.StatusPending)
		err := scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusPending}, now)
		require.ErrorIs(t, err, scim.ErrIllegalTransition)
	})

	t.Run("unknown current status rejected", func(t *testing.T) {
		entry := newEntry(scim.EntryStatus("weird"))
		err := scim.ApplyOutcome(entry, scim.Outcome{Status: scim.StatusApplied}, now)
		require.ErrorIs(t, err, scim.ErrIllegalTransition)
	})
}

func TestResetForRetry(t *testing.T) {
	now := time.Now().UTC()
	entry := &scim.Entry{ID: uuid.Must(uuid.NewV4()), Status: scim.StatusFailed}
	require.NoError(t, scim.ResetForRetry(entry, now))
	assert.Equal(t, scim.StatusPending, entry.Status)

	applied := &scim.Entry{ID: uuid.Must(uuid.NewV4()), Status: scim.StatusApplied}
	require.ErrorIs(t, scim.ResetForRetry(applied, now), scim.ErrIllegalTransition)
}

func TestRetryPolicy(t *testing.T) {
	policy := scim.DefaultRetryPolicy()
	assert.Equal(t, 3, policy.MaxAttemptsOrZero())

	transient := &scim.Entry{Status: scim.StatusFailed, FailureCategory: scim.FailureTransient, Attempts: 1}
	assert.True(t, policy.ShouldRetry(transient))
	transient.Attempts = 3
	assert.False(t, policy.ShouldRetry(transient), "attempt budget exhausted")

	crossTenant := &scim.Entry{Status: scim.StatusFailed, FailureCategory: scim.FailureGroupCrossTenant, Attempts: 1}
	assert.False(t, policy.ShouldRetry(crossTenant), "integrity violations are not auto-retried")

	assert.False(t, policy.ShouldRetry(&scim.Entry{Status: scim.StatusPending}))
}

func TestDeriveBatchState(t *testing.T) {
	assert.Equal(t, scim.BatchCompleted, scim.DeriveBatchState(nil))
	assert.Equal(t, scim.BatchCompleted, scim.DeriveBatchState([]*scim.Entry{{Status: scim.StatusApplied}, {Status: scim.StatusApplied}}))
	assert.Equal(t, scim.BatchFailed, scim.DeriveBatchState([]*scim.Entry{{Status: scim.StatusFailed}, {Status: scim.StatusFailed}}))
	assert.Equal(t, scim.BatchPartial, scim.DeriveBatchState([]*scim.Entry{{Status: scim.StatusApplied}, {Status: scim.StatusFailed}}))
}

func TestBuildPlanActions(t *testing.T) {
	batch := &scim.Batch{ID: uuid.Must(uuid.NewV4())}
	entries := []*scim.Entry{
		{ID: uuid.Must(uuid.NewV4()), Seq: 0, DedupKey: "a", Status: scim.StatusApplied},
		{ID: uuid.Must(uuid.NewV4()), Seq: 1, DedupKey: "b", Status: scim.StatusPending},
		{ID: uuid.Must(uuid.NewV4()), Seq: 2, DedupKey: "c", Status: scim.StatusFailed, FailureCategory: scim.FailureGroupCrossTenant, Attempts: 1},
		{ID: uuid.Must(uuid.NewV4()), Seq: 3, DedupKey: "d", Status: scim.StatusFailed, FailureCategory: scim.FailureTransient, Attempts: 1},
		{ID: uuid.Must(uuid.NewV4()), Seq: 4, DedupKey: "b", Status: scim.StatusPending},
	}
	plan, err := scim.BuildPlan(batch, entries, scim.DefaultRetryPolicy())
	require.NoError(t, err)
	require.Len(t, plan.Decisions, 5)
	assert.Equal(t, scim.ActionSkipApplied, plan.Decisions[0].Action)
	assert.Equal(t, scim.ActionProcess, plan.Decisions[1].Action)
	assert.Equal(t, scim.ActionSkipParked, plan.Decisions[2].Action)
	assert.Equal(t, scim.ActionProcess, plan.Decisions[3].Action)
	assert.Equal(t, scim.ActionDedupe, plan.Decisions[4].Action)

	_, err = scim.BuildPlan(batch, []*scim.Entry{{Status: scim.EntryStatus("bogus")}}, scim.DefaultRetryPolicy())
	require.ErrorIs(t, err, scim.ErrIllegalTransition)
}

func TestExtractSCIMGroupRefs(t *testing.T) {
	payload := json.RawMessage(`{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "groups": [{"value": "g-1", "$ref": "/Groups/g-1"}, {"value": "g-2"}],
  "groupRefs": ["g-3", "/Groups/g-4"]
}`)
	refs := scim.ExtractSCIMGroupRefs(payload)
	assert.ElementsMatch(t, []string{"g-1", "g-2", "g-3", "g-4"}, refs)
	assert.Empty(t, scim.ExtractSCIMGroupRefs(nil))
	assert.Empty(t, scim.ExtractSCIMGroupRefs(json.RawMessage(`not-json`)))
}
