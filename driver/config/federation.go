package config

import (
	"context"
	"time"

	"github.com/ory/kratos/federation"
)

const (
	ViperKeyFederationLogout        = "federation.logout"
	ViperKeyFederationLogoutEnabled = ViperKeyFederationLogout + ".enabled"
	ViperKeyFederationLogoutTargets = ViperKeyFederationLogout + ".targets"
)

type FederationLogoutConfig struct {
	Enabled            bool                `json:"enabled" koanf:"enabled"`
	PropagationTimeout string              `json:"propagation_timeout" koanf:"propagation_timeout"`
	RequestTimeout     string              `json:"request_timeout" koanf:"request_timeout"`
	DispatchInterval   string              `json:"dispatch_interval" koanf:"dispatch_interval"`
	ReconcileInterval  string              `json:"reconcile_interval" koanf:"reconcile_interval"`
	Retention          string              `json:"retention" koanf:"retention"`
	Targets            []federation.Target `json:"targets" koanf:"targets"`
}

func (p *Config) FederationLogout(ctx context.Context) FederationLogoutConfig {
	var cfg FederationLogoutConfig
	_ = p.GetProvider(ctx).Unmarshal(ViperKeyFederationLogout, &cfg)
	return cfg
}

func (c FederationLogoutConfig) Policy() federation.Policy {
	policy := federation.DefaultPolicy()
	if duration, err := time.ParseDuration(c.PropagationTimeout); err == nil && duration > 0 {
		policy.PropagationSLA = duration
	}
	if duration, err := time.ParseDuration(c.RequestTimeout); err == nil && duration > 0 {
		policy.RequestTimeout = duration
	}
	if duration, err := time.ParseDuration(c.DispatchInterval); err == nil && duration > 0 {
		policy.DispatchInterval = duration
	}
	if duration, err := time.ParseDuration(c.ReconcileInterval); err == nil && duration > 0 {
		policy.ReconcileInterval = duration
	}
	if duration, err := time.ParseDuration(c.Retention); err == nil && duration > 0 {
		policy.Retention = duration
	}
	return policy
}

func (p *Config) FederationLogoutEnabled(ctx context.Context) bool {
	return p.GetProvider(ctx).BoolF(ViperKeyFederationLogoutEnabled, false)
}

func (p *Config) FederationLogoutTargets(ctx context.Context) []federation.Target {
	cfg := p.FederationLogout(ctx)
	return cfg.Targets
}
