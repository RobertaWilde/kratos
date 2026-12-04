package scim_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/scim"
)

type applyCall struct {
	tenantCode string
	key        string
	seq        int
}

// fakeApplier is a scriptable EntryApplier recording every call.
type fakeApplier struct {
	mu        sync.Mutex
	calls     []applyCall
	fail      map[string]error
	panicKeys map[string]bool
	ids       map[string]uuid.UUID
	hook      func(req scim.ApplyRequest) (scim.ApplyResult, error)
}

func newFakeApplier() *fakeApplier {
	return &fakeApplier{
		fail:      make(map[string]error),
		panicKeys: make(map[string]bool),
		ids:       make(map[string]uuid.UUID),
	}
}

func (f *fakeApplier) Apply(_ context.Context, req scim.ApplyRequest) (scim.ApplyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tenantCode := ""
	if req.Tenant != nil {
		tenantCode = req.Tenant.Code
	}
	f.calls = append(f.calls, applyCall{tenantCode: tenantCode, key: req.Entry.DedupKey, seq: req.Entry.Seq})

	if f.hook != nil {
		return f.hook(req)
	}
	if f.panicKeys[req.Entry.DedupKey] {
		panic("fake applier panic for " + req.Entry.DedupKey)
	}
	if err, ok := f.fail[req.Entry.DedupKey]; ok {
		return scim.ApplyResult{}, err
	}
	id := uuid.Must(uuid.NewV4())
	f.ids[req.Entry.DedupKey] = id
	return scim.ApplyResult{IdentityID: id}, nil
}

func (f *fakeApplier) CallKeys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := make([]string, 0, len(f.calls))
	for _, call := range f.calls {
		keys = append(keys, call.key)
	}
	return keys
}

func (f *fakeApplier) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeApplier) CallsForTenant(code string) []applyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []applyCall
	for _, call := range f.calls {
		if call.tenantCode == code {
			out = append(out, call)
		}
	}
	return out
}

func newTestService(t *testing.T, applier scim.EntryApplier, opts ...scim.Option) (*scim.Service, *scim.MemoryStore, *scim.MemoryGroupDirectory) {
	t.Helper()
	store := scim.NewMemoryStore()
	groups := scim.NewMemoryGroupDirectory()
	opts = append(opts, scim.WithReferenceChecker(&scim.GroupReferenceChecker{Directory: groups}))
	svc := scim.NewService(store, applier, opts...)
	return svc, store, groups
}

func mustRegisterTenant(t *testing.T, ctx context.Context, svc *scim.Service, code string) *scim.Tenant {
	t.Helper()
	tenant, err := svc.RegisterTenant(ctx, code, code+" name")
	require.NoError(t, err)
	return tenant
}

func userInput(key string, payload string) scim.EntryInput {
	if payload == "" {
		payload = `{"userName":"` + key + `"}`
	}
	return scim.EntryInput{
		Key:          key,
		ResourceType: scim.ResourceUser,
		Payload:      json.RawMessage(payload),
	}
}

func entryResultByKey(report *scim.BatchReport, key string) scim.EntryResult {
	for _, result := range report.Entries {
		if result.Key == key {
			return result
		}
	}
	return scim.EntryResult{}
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	return raw
}
