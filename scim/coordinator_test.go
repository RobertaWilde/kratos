package scim_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/scim"
)

func TestEmptyBatch(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	svc, store, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")

	batch, err := svc.Submit(ctx, "acme", scim.BatchSpec{Source: scim.SourceSCIMBulk})
	require.NoError(t, err)
	assert.Equal(t, 0, batch.Total)
	assert.Equal(t, scim.BatchPending, batch.State)

	entries, err := store.ListEntries(ctx, batch.ID)
	require.NoError(t, err)
	assert.Empty(t, entries)

	report, err := svc.ProcessBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchCompleted, report.State)
	assert.Zero(t, report.Total)
	assert.Zero(t, report.Applied)
	assert.Zero(t, report.Failed)
	assert.Empty(t, report.Entries)
	assert.Zero(t, app.CallCount())

	// Resuming an empty completed batch is a no-op success.
	resumed, err := svc.Resume(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchCompleted, resumed.State)

	stored, err := store.GetBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchCompleted, stored.State)
	assert.NotNil(t, stored.FinishedAt)
}

func TestAllFailedBatchClassifiedAndManuallyRetried(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	app.fail["u1"] = fmt.Errorf("malformed SCIM payload: %w", scim.ErrInvalidEntry)
	app.fail["u2"] = scim.NewSyncError(scim.FailureInvalidEntry, "missing_user_name", scim.ErrInvalidEntry)
	app.fail["u3"] = fmt.Errorf("validation rejected: %w", scim.ErrInvalidEntry)

	svc, store, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")

	batch, err := svc.Submit(ctx, "acme", scim.BatchSpec{
		Entries: []scim.EntryInput{userInput("u1", ""), userInput("u2", ""), userInput("u3", "")},
	})
	require.NoError(t, err)
	require.Equal(t, 3, batch.Total)

	report, err := svc.ProcessBatch(ctx, batch.ID)
	require.NoError(t, err, "entry failures must not surface as a Go error")
	assert.Equal(t, scim.BatchFailed, report.State)
	assert.Equal(t, 0, report.Applied)
	assert.Equal(t, 3, report.Failed)
	assert.Equal(t, 3, app.CallCount())

	for _, key := range []string{"u1", "u2", "u3"} {
		result := entryResultByKey(report, key)
		assert.Equal(t, scim.StatusFailed, result.Status, key)
		assert.Equal(t, scim.FailureInvalidEntry, result.Category, key)
		assert.False(t, result.Retryable, key)
		assert.Equal(t, 1, result.Attempts, key)
	}

	storedEntries, err := store.ListEntries(ctx, batch.ID)
	require.NoError(t, err)
	for _, entry := range storedEntries {
		assert.Equal(t, scim.StatusFailed, entry.Status)
		assert.Equal(t, scim.FailureInvalidEntry, entry.FailureCategory)
	}
	storedBatch, err := store.GetBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchFailed, storedBatch.State)
	assert.Equal(t, 3, storedBatch.FailedCount)

	// Operator fixes the payloads downstream; forced retry re-runs every
	// parked entry and the batch converges to completed.
	app.fail = make(map[string]error)
	retried, err := svc.RetryFailedBatch(ctx, batch.ID, true)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchCompleted, retried.State)
	assert.Equal(t, 3, retried.Applied)
	assert.Zero(t, retried.Failed)
	assert.Equal(t, 6, app.CallCount(), "failed entries are retried once more each")

	for _, key := range []string{"u1", "u2", "u3"} {
		result := entryResultByKey(retried, key)
		assert.Equal(t, scim.StatusApplied, result.Status)
		assert.Equal(t, 2, result.Attempts)
		assert.NotEqual(t, uuid.Nil, result.IdentityID)
	}
}

func TestResumeRetriesRetryableFailuresAndSkipsApplied(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	// A transient downstream error on the middle entry only.
	app.fail["u2"] = errors.New("connection reset by peer")

	svc, _, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")

	batch, err := svc.Submit(ctx, "acme", scim.BatchSpec{
		Entries: []scim.EntryInput{userInput("u1", ""), userInput("u2", ""), userInput("u3", "")},
	})
	require.NoError(t, err)

	first, err := svc.ProcessBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchPartial, first.State)
	assert.Equal(t, 2, first.Applied)
	assert.Equal(t, 1, first.Failed)
	failed := entryResultByKey(first, "u2")
	assert.Equal(t, scim.StatusFailed, failed.Status)
	assert.True(t, failed.Retryable)
	assert.Equal(t, scim.FailureApplierError, failed.Category)
	assert.Equal(t, []string{"u1", "u2", "u3"}, app.CallKeys())

	// Crash/restart: resume the same batch. The transient entry is retried
	// automatically; applied entries are skipped and not re-applied.
	delete(app.fail, "u2")
	second, err := svc.Resume(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchCompleted, second.State)
	assert.Equal(t, 3, second.Applied)
	assert.Zero(t, second.Failed)
	assert.Equal(t, []string{"u1", "u2", "u3", "u2"}, app.CallKeys(),
		"only the retry-eligible failed entry is attempted again")

	// A third resume is a pure skip: no applier calls.
	third, err := svc.Resume(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchCompleted, third.State)
	assert.Equal(t, 4, app.CallCount())
}

func TestDuplicateDeliveryIntraBatchAndCrossBatch(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	svc, store, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")

	// Same logical key twice in one payload: collapsed at ingestion.
	first, err := svc.Submit(ctx, "acme", scim.BatchSpec{Entries: []scim.EntryInput{
		userInput("dup-user", `{"userName":"alice@example.com","first":true}`),
		userInput("dup-user", `{"userName":"alice@example.com","first":false}`),
	}})
	require.NoError(t, err)
	assert.Equal(t, 1, first.Total)
	assert.Equal(t, 1, first.DuplicateCount)
	entries, err := store.ListEntries(ctx, first.ID)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	report, err := svc.ProcessBatch(ctx, first.ID)
	require.NoError(t, err)
	assert.True(t, report.AllApplied())
	assert.Equal(t, 1, app.CallCount())
	firstIdentity := entryResultByKey(report, "dup-user").IdentityID
	assert.NotEqual(t, uuid.Nil, firstIdentity)

	// The same entry is delivered again in a new batch (at-least-once SCIM
	// delivery): it is recognized as already applied and never re-applied.
	second, err := svc.Submit(ctx, "acme", scim.BatchSpec{
		ExternalID: "bulk-retry-0001",
		Entries:    []scim.EntryInput{userInput("dup-user", `{"userName":"alice@example.com"}`)},
	})
	require.NoError(t, err)
	secondReport, err := svc.ProcessBatch(ctx, second.ID)
	require.NoError(t, err)
	assert.True(t, secondReport.AllApplied())
	assert.Equal(t, 1, secondReport.Duplicates)
	dupResult := entryResultByKey(secondReport, "dup-user")
	assert.True(t, dupResult.Duplicate)
	assert.Equal(t, firstIdentity, dupResult.IdentityID)
	assert.Equal(t, 1, app.CallCount(), "the identity applier must not run twice")

	// The same key in a different tenant is a different logical entry.
	mustRegisterTenant(t, ctx, svc, "beta")
	betaBatch, err := svc.Submit(ctx, "beta", scim.BatchSpec{
		Entries: []scim.EntryInput{userInput("dup-user", `{"userName":"alice@example.com"}`)},
	})
	require.NoError(t, err)
	betaReport, err := svc.ProcessBatch(ctx, betaBatch.ID)
	require.NoError(t, err)
	assert.True(t, betaReport.AllApplied())
	assert.Equal(t, 2, app.CallCount(), "tenant-scoped keys isolate duplicates")
	assert.Len(t, app.CallsForTenant("acme"), 1)
	assert.Len(t, app.CallsForTenant("beta"), 1)
}

func TestTenantNotFoundDoesNotCreateStateAndIsIsolated(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	svc, store, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")

	spec := scim.BatchSpec{Entries: []scim.EntryInput{userInput("u1", "")}}
	_, err := svc.Submit(ctx, "ghost-tenant", spec)
	require.Error(t, err)
	var syncErr *scim.SyncError
	require.True(t, errors.As(err, &syncErr))
	assert.Equal(t, scim.FailureTenantNotFound, syncErr.Category)
	assert.False(t, syncErr.Retryable)
	assert.True(t, errors.Is(err, scim.ErrTenantNotFound))

	// No tenant rows / batches were created for the unknown tenant.
	_, err = store.GetTenantByCode(ctx, "ghost-tenant")
	assert.ErrorIs(t, err, scim.ErrTenantNotFound)

	good, err := svc.Submit(ctx, "acme", scim.BatchSpec{Entries: []scim.EntryInput{userInput("acme-u1", "")}})
	require.NoError(t, err)

	run := svc.RunTenants(ctx, "ghost-tenant", "acme")
	ghost := run.TenantReportFor("ghost-tenant")
	require.NotNil(t, ghost)
	require.NotNil(t, ghost.Error)
	assert.Equal(t, scim.FailureTenantNotFound, ghost.Error.Category)
	assert.Equal(t, uuid.Nil, ghost.TenantID)
	assert.Empty(t, ghost.Batches)

	acme := run.TenantReportFor("acme")
	require.NotNil(t, acme)
	require.Len(t, acme.Batches, 1)
	assert.Equal(t, good.ID, acme.Batches[0].BatchID)
	assert.True(t, acme.Batches[0].AllApplied())
	assert.Equal(t, 1, app.CallCount())
}

func TestOneTenantFailureDoesNotAffectOtherTenants(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	for _, key := range []string{"bad-1", "bad-2"} {
		app.fail[key] = fmt.Errorf("reject: %w", scim.ErrInvalidEntry)
	}
	svc, _, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "good-tenant")
	mustRegisterTenant(t, ctx, svc, "bad-tenant")

	goodBatch, err := svc.Submit(ctx, "good-tenant", scim.BatchSpec{
		Entries: []scim.EntryInput{userInput("good-1", ""), userInput("good-2", "")},
	})
	require.NoError(t, err)
	badBatch, err := svc.Submit(ctx, "bad-tenant", scim.BatchSpec{
		Entries: []scim.EntryInput{userInput("bad-1", ""), userInput("bad-2", "")},
	})
	require.NoError(t, err)

	run := svc.RunTenants(ctx, "missing-tenant", "bad-tenant", "good-tenant")

	missing := run.TenantReportFor("missing-tenant")
	require.NotNil(t, missing)
	assert.Equal(t, scim.FailureTenantNotFound, missing.Error.Category)

	bad := run.TenantReportFor("bad-tenant")
	require.NotNil(t, bad)
	require.Len(t, bad.Batches, 1)
	assert.Equal(t, badBatch.ID, bad.Batches[0].BatchID)
	assert.Equal(t, scim.BatchFailed, bad.Batches[0].State)
	assert.Equal(t, 2, bad.Batches[0].Failed)
	for _, key := range []string{"bad-1", "bad-2"} {
		assert.Equal(t, scim.FailureInvalidEntry, entryResultByKey(bad.Batches[0], key).Category)
	}

	good := run.TenantReportFor("good-tenant")
	require.NotNil(t, good)
	require.Len(t, good.Batches, 1)
	assert.Equal(t, goodBatch.ID, good.Batches[0].BatchID)
	assert.True(t, good.Batches[0].AllApplied())

	// Every tenant's entries were attempted exactly once in this run.
	assert.Len(t, app.CallsForTenant("bad-tenant"), 2)
	assert.Len(t, app.CallsForTenant("good-tenant"), 2)
	assert.Equal(t, 4, app.CallCount())
}

func TestEntryReferencingForeignTenantGroupIsClassified(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	svc, _, groups := newTestService(t, app)
	acme := mustRegisterTenant(t, ctx, svc, "acme")
	beta := mustRegisterTenant(t, ctx, svc, "beta")

	groups.Put(&scim.Group{ID: "g-acme", TenantID: acme.ID, Name: "Acme Engineers"})
	groups.Put(&scim.Group{ID: "g-other", TenantID: beta.ID, Name: "Beta Admins"})

	batch, err := svc.Submit(ctx, "acme", scim.BatchSpec{Entries: []scim.EntryInput{
		{Key: "u-ok", ResourceType: scim.ResourceUser, Payload: mustJSON(t, map[string]any{"userName": "ok"}), GroupRefs: []string{"g-acme"}},
		{Key: "u-cross", ResourceType: scim.ResourceUser, Payload: mustJSON(t, map[string]any{"userName": "cross"}), GroupRefs: []string{"g-other"}},
		{Key: "u-missing", ResourceType: scim.ResourceUser, Payload: mustJSON(t, map[string]any{"userName": "missing"}), GroupRefs: []string{"g-later"}},
		// SCIM payload-embedded group reference to another tenant's group.
		{Key: "u-payload-cross", ResourceType: scim.ResourceUser,
			Payload: mustJSON(t, map[string]any{"userName": "payload-cross", "groups": []map[string]string{{"value": "g-other"}}})},
	}})
	require.NoError(t, err)

	report, err := svc.ProcessBatch(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchPartial, report.State)
	assert.Equal(t, 1, report.Applied, "only the entry referencing its own group applies")
	assert.Equal(t, 3, report.Failed)

	cross := entryResultByKey(report, "u-cross")
	assert.Equal(t, scim.StatusFailed, cross.Status)
	assert.Equal(t, scim.FailureGroupCrossTenant, cross.Category)
	assert.False(t, cross.Retryable)
	assert.Contains(t, cross.Message, "g-other")

	payloadCross := entryResultByKey(report, "u-payload-cross")
	assert.Equal(t, scim.FailureGroupCrossTenant, payloadCross.Category)

	missing := entryResultByKey(report, "u-missing")
	assert.Equal(t, scim.FailureGroupNotFound, missing.Category)
	assert.True(t, missing.Retryable)

	// Reference validation blocks the applier for every bad reference.
	assert.Equal(t, []string{"u-ok"}, app.CallKeys())

	// The missing group is synced later; a resume retries only that entry.
	groups.Put(&scim.Group{ID: "g-later", TenantID: acme.ID, Name: "Later Group"})
	resumed, err := svc.Resume(ctx, batch.ID)
	require.NoError(t, err)
	assert.Equal(t, scim.BatchPartial, resumed.State, "cross-tenant entries stay parked")
	assert.Equal(t, 2, resumed.Applied)
	assert.Equal(t, 2, resumed.Failed)
	assert.Equal(t, scim.StatusFailed, entryResultByKey(resumed, "u-cross").Status)
	assert.Equal(t, scim.StatusApplied, entryResultByKey(resumed, "u-missing").Status)
	assert.Equal(t, []string{"u-ok", "u-missing"}, app.CallKeys())

	// A forced manual retry still rejects the cross-tenant reference and
	// never invokes the identity applier for it.
	forced, err := svc.RetryFailedBatch(ctx, batch.ID, true)
	require.NoError(t, err)
	assert.Equal(t, scim.FailureGroupCrossTenant, entryResultByKey(forced, "u-cross").Category)
	assert.Equal(t, scim.FailureGroupCrossTenant, entryResultByKey(forced, "u-payload-cross").Category)
	assert.Equal(t, []string{"u-ok", "u-missing"}, app.CallKeys())

	// The owning tenant can legitimately sync entries referencing its group.
	betaBatch, err := svc.Submit(ctx, "beta", scim.BatchSpec{Entries: []scim.EntryInput{
		{Key: "beta-u1", ResourceType: scim.ResourceUser, Payload: mustJSON(t, map[string]any{"userName": "beta"}), GroupRefs: []string{"g-other"}},
	}})
	require.NoError(t, err)
	betaReport, err := svc.ProcessBatch(ctx, betaBatch.ID)
	require.NoError(t, err)
	assert.True(t, betaReport.AllApplied())
	assert.Len(t, app.CallsForTenant("beta"), 1)
}

func TestApplierPanicIsContainedPerEntry(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	app.panicKeys["boom"] = true
	svc, _, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")

	batch, err := svc.Submit(ctx, "acme", scim.BatchSpec{Entries: []scim.EntryInput{
		userInput("good-1", ""),
		userInput("boom", ""),
		userInput("good-2", ""),
	}})
	require.NoError(t, err)

	report, err := svc.ProcessBatch(ctx, batch.ID)
	require.NoError(t, err, "a panicked entry must not abort the batch")
	assert.Equal(t, scim.BatchPartial, report.State)
	assert.Equal(t, 2, report.Applied)
	panicked := entryResultByKey(report, "boom")
	assert.Equal(t, scim.StatusFailed, panicked.Status)
	assert.Equal(t, scim.FailureInternal, panicked.Category)
	assert.True(t, panicked.Retryable)
	assert.Equal(t, []string{"good-1", "boom", "good-2"}, app.CallKeys())

	delete(app.panicKeys, "boom")
	retried, err := svc.Resume(ctx, batch.ID)
	require.NoError(t, err)
	assert.True(t, retried.AllApplied())
	assert.Equal(t, []string{"good-1", "boom", "good-2", "boom"}, app.CallKeys())
}

func TestSubmitWithIdempotentExternalBatchID(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	svc, _, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")

	spec := scim.BatchSpec{ExternalID: "bulk-xyz", Entries: []scim.EntryInput{userInput("u1", "")}}
	first, err := svc.Submit(ctx, "acme", spec)
	require.NoError(t, err)
	second, err := svc.Submit(ctx, "acme", spec)
	require.NoError(t, err)
	assert.Equal(t, first.ID, second.ID, "repeated bulk request returns the same batch")

	report, err := svc.ProcessBatch(ctx, second.ID)
	require.NoError(t, err)
	assert.True(t, report.AllApplied())
	assert.Equal(t, 1, app.CallCount())
}
