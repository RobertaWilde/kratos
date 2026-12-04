package scim_test

import (
	"context"
	"fmt"

	"github.com/ory/kratos/scim"
)

// ExampleService_bulkSync shows the tenant-isolated state machine: one entry
// referencing the tenant's own group applies, while an entry referencing a
// group owned by another tenant is classified and contained.
func ExampleService_bulkSync() {
	ctx := context.Background()
	store := scim.NewMemoryStore()
	applier := newFakeApplier()
	groups := scim.NewMemoryGroupDirectory()
	svc := scim.NewService(store, applier,
		scim.WithReferenceChecker(&scim.GroupReferenceChecker{Directory: groups}))

	tenant, err := svc.RegisterTenant(ctx, "acme", "Acme")
	if err != nil {
		panic(err)
	}
	beta, err := svc.RegisterTenant(ctx, "beta", "Beta")
	if err != nil {
		panic(err)
	}
	groups.Put(&scim.Group{ID: "g-eng", TenantID: tenant.ID})
	groups.Put(&scim.Group{ID: "g-other", TenantID: beta.ID})

	batch, err := svc.Submit(ctx, "acme", scim.BatchSpec{Entries: []scim.EntryInput{
		{
			Key:          "User:alice",
			ResourceType: scim.ResourceUser,
			Payload:      []byte(`{"userName":"alice"}`),
			GroupRefs:    []string{"g-eng"},
		},
		{
			Key:          "User:bob",
			ResourceType: scim.ResourceUser,
			Payload:      []byte(`{"userName":"bob"}`),
			GroupRefs:    []string{"g-other"},
		},
	}})
	if err != nil {
		panic(err)
	}

	report, err := svc.ProcessBatch(ctx, batch.ID)
	if err != nil {
		panic(err)
	}
	fmt.Println(report.State, report.Applied, report.Failed)
	for _, entry := range report.Entries {
		if entry.Status == scim.StatusFailed {
			fmt.Println(entry.Key, entry.Category)
		}
	}

	// Output:
	// partial 1 1
	// User:bob group_cross_tenant
}
