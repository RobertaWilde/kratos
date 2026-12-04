package scim_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/persistence"
	"github.com/ory/kratos/scim"
)

// Compile-time compatibility: the real Kratos persistence.Persister (and the
// identity pool it embeds) satisfies the IdentityWriter surface used by the
// SCIM applier.
var _ scim.IdentityWriter = persistence.Persister(nil)

type capturingIdentityWriter struct {
	created []*identity.Identity
	err     error
}

func (w *capturingIdentityWriter) CreateIdentity(_ context.Context, ident *identity.Identity) error {
	w.created = append(w.created, ident)
	return w.err
}

func TestIdentityApplierMapsToKratosIdentity(t *testing.T) {
	ctx := context.Background()
	writer := &capturingIdentityWriter{}
	applier := scim.NewIdentityApplier(writer, "default")
	tenant := &scim.Tenant{ID: uuid.Must(uuid.NewV4()), Code: "acme"}
	entry := &scim.Entry{
		ID:       uuid.Must(uuid.NewV4()),
		TenantID: tenant.ID,
		DedupKey: "User:alice@example.com",
		Payload:  json.RawMessage(`{"userName":"alice","email":"alice@example.com"}`),
		Status:   scim.StatusPending,
	}

	result, err := applier.Apply(ctx, scim.ApplyRequest{Tenant: tenant, Entry: entry})
	require.NoError(t, err)
	require.Len(t, writer.created, 1)

	ident := writer.created[0]
	assert.NotEqual(t, uuid.Nil, ident.ID)
	assert.Equal(t, "default", ident.SchemaID)
	assert.Equal(t, identity.StateActive, ident.State)
	assert.Equal(t, "User:alice@example.com", string(ident.ExternalID),
		"the tenant-scoped dedup key is linked as the Kratos external id")
	assert.Equal(t, ident.ID, result.IdentityID)

	var traits map[string]any
	require.NoError(t, json.Unmarshal(ident.Traits, &traits))
	assert.Equal(t, "alice", traits["userName"])
	assert.Equal(t, "alice@example.com", traits["email"])

	// The produced identity is a well-formed Kratos identity value with the
	// default credential map initialized by identity.NewIdentity.
	assert.NotNil(t, ident.Credentials)
}

func TestIdentityApplierUnwrapsNestedTraits(t *testing.T) {
	writer := &capturingIdentityWriter{}
	applier := scim.NewIdentityApplier(writer, "scim-users")
	entry := &scim.Entry{
		DedupKey: "User:bob",
		Payload:  json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"traits":{"display_name":"Bob"}}`),
	}
	_, err := applier.Apply(context.Background(), scim.ApplyRequest{Entry: entry})
	require.NoError(t, err)
	require.Len(t, writer.created, 1)
	assert.Equal(t, "scim-users", writer.created[0].SchemaID)
	var traits map[string]any
	require.NoError(t, json.Unmarshal(writer.created[0].Traits, &traits))
	assert.Equal(t, "Bob", traits["display_name"])
	assert.NotContains(t, traits, "schemas")
}

func TestIdentityApplierClassifiesConflict(t *testing.T) {
	writer := &capturingIdentityWriter{}
	// Wrap the sentinel so errors.Is works through the writer boundary.
	writer.err = errors.Join(errors.New("create failed"), scim.ErrIdentityConflict)
	applier := scim.NewIdentityApplier(writer, "default")
	entry := &scim.Entry{DedupKey: "User:dup", Payload: json.RawMessage(`{}`)}
	_, err := applier.Apply(context.Background(), scim.ApplyRequest{Entry: entry})
	require.Error(t, err)
	var syncErr *scim.SyncError
	require.True(t, errors.As(err, &syncErr))
	assert.Equal(t, scim.FailureIdentityConflict, syncErr.Category)
}

func TestIdentityApplierRejectsInvalidTraits(t *testing.T) {
	writer := &capturingIdentityWriter{}
	applier := scim.NewIdentityApplier(writer, "default")
	entry := &scim.Entry{DedupKey: "User:bad", Payload: json.RawMessage(`{not-json`)}
	_, err := applier.Apply(context.Background(), scim.ApplyRequest{Entry: entry})
	require.Error(t, err)
	var syncErr *scim.SyncError
	require.True(t, errors.As(err, &syncErr))
	assert.Equal(t, scim.FailureInvalidEntry, syncErr.Category)
	assert.Empty(t, writer.created)
}
