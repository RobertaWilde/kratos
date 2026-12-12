// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"context"
	"encoding/base64"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
	"github.com/ory/x/logrusx"
)

func TestFederationLogoutConfigUsesNestedSchemaContract(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	logger := logrusx.New("", "")
	schemaBytes, err := os.ReadFile("stub/.identity.test.json")
	require.NoError(t, err)
	identitySchemaURL := "base64://" + base64.StdEncoding.EncodeToString(schemaBytes)
	conf := config.MustNew(t, logger, &contextx.Default{}, configx.WithValues(map[string]any{
		"dsn":                                    "sqlite://file::memory:?_fk=true",
		"identity.default_schema_id":             "default",
		"identity.schemas":                       []map[string]any{{"id": "default", "url": identitySchemaURL}},
		"selfservice.default_browser_return_url": "https://app.example.com/login",
		"federation": map[string]any{
			"logout": map[string]any{
				"enabled":             true,
				"dispatch_interval":   "250ms",
				"reconcile_interval":  "30m",
				"retention":           "168h",
				"propagation_timeout": "10s",
				"request_timeout":     "2s",
				"targets": []map[string]any{
					{
						"key":      "domain-b",
						"domain":   "b.example.com",
						"endpoint": "https://b.example.com/federation/v1/revocation/events",
					},
				},
			},
		},
	}))

	cfg := conf.FederationLogout(ctx)
	require.True(t, cfg.Enabled)
	require.Equal(t, "250ms", cfg.DispatchInterval)
	require.Equal(t, "30m", cfg.ReconcileInterval)
	require.Equal(t, "168h", cfg.Retention)
	require.Equal(t, "10s", cfg.PropagationTimeout)
	require.Equal(t, "2s", cfg.RequestTimeout)
	require.Len(t, cfg.Targets, 1)
	require.Equal(t, "domain-b", cfg.Targets[0].Key)
	require.Equal(t, "https://b.example.com/federation/v1/revocation/events", cfg.Targets[0].Endpoint)

	policy := cfg.Policy()
	require.Equal(t, 2*time.Second, policy.RequestTimeout)
	require.Equal(t, 10*time.Second, policy.PropagationSLA)
	require.Equal(t, 250*time.Millisecond, policy.DispatchInterval)
	require.Equal(t, 30*time.Minute, policy.ReconcileInterval)
	require.Equal(t, 7*24*time.Hour, policy.Retention)
	require.True(t, conf.FederationLogoutEnabled(ctx))
	require.Len(t, conf.FederationLogoutTargets(ctx), 1)
}

func TestFederationLogoutConfigRejectsFlatLegacyShape(t *testing.T) {
	t.Parallel()

	schemaBytes, err := os.ReadFile("stub/.identity.test.json")
	require.NoError(t, err)
	identitySchemaURL := "base64://" + base64.StdEncoding.EncodeToString(schemaBytes)
	_, err = config.New(
		context.Background(),
		logrusx.New("", ""),
		io.Discard,
		&contextx.Default{},
		configx.WithValues(map[string]any{
			"dsn":                                    "sqlite://file::memory:?_fk=true",
			"identity.default_schema_id":             "default",
			"identity.schemas":                       []map[string]any{{"id": "default", "url": identitySchemaURL}},
			"selfservice.default_browser_return_url": "https://app.example.com/login",
			"federation": map[string]any{
				"enabled": true,
				"targets": []map[string]any{
					{"key": "domain-b", "endpoint": "https://b.example.com/revocation"},
				},
			},
		}),
	)
	require.Error(t, err)
}
