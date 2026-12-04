package scim_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/scim"
)

func TestDecodeBulkRequest(t *testing.T) {
	body := `{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
  "Operations": [
    {"method":"POST","path":"/Users","bulkId":"b1","data":{"userName":"alice","groups":[{"value":"g1"}]}},
    {"method":"PUT","path":"/Users/u-42","data":{"userName":"bob"}},
    {"method":"POST","path":"/Groups","data":{"displayName":"admins"}},
    {"method":"DELETE","path":"/Groups/g-9"}
  ]
}`
	spec, err := scim.DecodeBulkRequest(strings.NewReader(body))
	require.NoError(t, err)
	require.Len(t, spec.Entries, 4)
	assert.Equal(t, scim.SourceSCIMBulk, spec.Source)
	assert.Equal(t, "User:b1", spec.Entries[0].Key)
	assert.Equal(t, scim.ResourceUser, spec.Entries[0].ResourceType)
	assert.Equal(t, "User:u-42", spec.Entries[1].Key, "path resource id is used as key")
	assert.Equal(t, scim.ResourceGroup, spec.Entries[2].ResourceType)
	assert.Equal(t, "Group:g-9", spec.Entries[3].Key)
	assert.Contains(t, string(spec.Entries[3].Payload), "DELETE")

	refs := scim.ExtractSCIMGroupRefs(spec.Entries[0].Payload)
	assert.Equal(t, []string{"g1"}, refs)

	_, err = scim.DecodeBulkRequest(strings.NewReader("{not json"))
	require.Error(t, err)
}

func TestBulkHandlerEndToEnd(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	svc, _, groups := newTestService(t, app)
	tenant := mustRegisterTenant(t, ctx, svc, "acme")
	beta := mustRegisterTenant(t, ctx, svc, "beta")
	groups.Put(&scim.Group{ID: "g-acme", TenantID: tenant.ID})
	groups.Put(&scim.Group{ID: "g-other", TenantID: beta.ID})

	mux := http.NewServeMux()
	handler := scim.NewBulkHandler(svc)
	mux.Handle("/scim/tenants/{tenant}/bulk", handler)

	body := `{"Operations":[
	  {"method":"POST","path":"/Users","data":{"userName":"alice","groups":[{"value":"g-acme"}]}},
	  {"method":"POST","path":"/Users","data":{"userName":"cross","groups":[{"value":"g-other"}]}}
	]}`
	req := httptest.NewRequest(http.MethodPost, "/scim/tenants/acme/bulk", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "application/scim+json")
	var response struct {
		Schemas []string         `json:"schemas"`
		Report  scim.BatchReport `json:"report"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	assert.Equal(t, scim.BatchPartial, response.Report.State)
	assert.Equal(t, 1, response.Report.Applied)
	assert.Equal(t, 1, response.Report.Failed)
	assert.Equal(t, scim.FailureGroupCrossTenant, entryResultByKey(&response.Report, "User:cross").Category)
	assert.Equal(t, 1, app.CallCount(), "only the valid entry reaches the identity applier")
}

func TestBulkHandlerUnknownTenantReturns404(t *testing.T) {
	app := newFakeApplier()
	svc, _, _ := newTestService(t, app)
	handler := scim.NewBulkHandler(svc)

	req := httptest.NewRequest(http.MethodPost, "/bulk", strings.NewReader(`{"Operations":[]}`))
	req.Header.Set("X-SCIM-Tenant", "ghost")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	var errBody map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errBody))
	assert.Equal(t, "tenant_not_found", errBody["scimType"])
}

func TestBulkHandlerRejectsBadMethodAndBody(t *testing.T) {
	svc, _, _ := newTestService(t, newFakeApplier())
	handler := scim.NewBulkHandler(svc)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bulk", nil))
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/bulk", strings.NewReader(`{bad`))
	req.Header.Set("X-SCIM-Tenant", "acme")
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestBulkHandlerAsyncSubmitReturnsAccepted(t *testing.T) {
	ctx := context.Background()
	app := newFakeApplier()
	svc, store, _ := newTestService(t, app)
	mustRegisterTenant(t, ctx, svc, "acme")
	handler := scim.NewBulkHandler(svc)
	handler.ProcessAfterSubmit = false

	req := httptest.NewRequest(http.MethodPost, "/bulk", strings.NewReader(`{"Operations":[{"method":"POST","path":"/Users","data":{"userName":"queued"}}]}`))
	req.Header.Set("X-SCIM-Tenant", "acme")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusAccepted, rec.Code)
	var accepted struct {
		BatchID string `json:"batch_id"`
		State   string `json:"state"`
		Total   int    `json:"total"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &accepted))
	assert.Equal(t, 1, accepted.Total)
	assert.Equal(t, "pending", accepted.State)
	assert.Equal(t, 0, app.CallCount())

	batchID := uuidMustParse(t, accepted.BatchID)
	report, err := svc.ProcessBatch(ctx, batchID)
	require.NoError(t, err)
	assert.True(t, report.AllApplied())
	_ = store
}

func uuidMustParse(t *testing.T, value string) uuid.UUID {
	t.Helper()
	parsed, err := uuid.FromString(value)
	require.NoError(t, err)
	return parsed
}
