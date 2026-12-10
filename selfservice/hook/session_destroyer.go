// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"net/http"

	"github.com/gofrs/uuid"
	"go.opentelemetry.io/otel/trace"

	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/selfservice/flow/recovery"
	"github.com/ory/kratos/selfservice/flow/settings"
	"github.com/ory/kratos/session"
	"github.com/ory/kratos/ui/node"
	"github.com/ory/kratos/x/events"
	"github.com/ory/x/logrusx"
	"github.com/ory/x/otelx"
)

var (
	_ login.PostHookExecutor               = new(SessionDestroyer)
	_ recovery.PostHookExecutor            = new(SessionDestroyer)
	_ settings.PostHookPostPersistExecutor = new(SessionDestroyer)
)

type (
	sessionDestroyerDependencies interface {
		session.ManagementProvider
		session.PersistenceProvider
		logrusx.Provider
	}
	SessionDestroyer struct {
		r sessionDestroyerDependencies
	}
)

func NewSessionDestroyer(r sessionDestroyerDependencies) *SessionDestroyer {
	return &SessionDestroyer{r: r}
}

func (e *SessionDestroyer) ExecuteLoginPostHook(_ http.ResponseWriter, r *http.Request, _ node.UiNodeGroup, _ *login.Flow, s *session.Session) error {
	return otelx.WithSpan(r.Context(), "selfservice.hook.SessionDestroyer.ExecuteLoginPostHook", func(ctx context.Context) error {
		revoked, err := e.r.SessionPersister().RevokeSessionsIdentityExcept(ctx, s.Identity.ID, s.ID)
		if err != nil {
			return err
		}
		e.traceRevoked(ctx, revoked, s.Identity.ID, s.ID)
		return nil
	})
}

func (e *SessionDestroyer) ExecutePostRecoveryHook(_ http.ResponseWriter, r *http.Request, _ *recovery.Flow, s *session.Session) error {
	return otelx.WithSpan(r.Context(), "selfservice.hook.SessionDestroyer.ExecutePostRecoveryHook", func(ctx context.Context) error {
		revoked, err := e.r.SessionPersister().RevokeSessionsIdentityExcept(ctx, s.Identity.ID, s.ID)
		if err != nil {
			return err
		}
		e.traceRevoked(ctx, revoked, s.Identity.ID, s.ID)
		return nil
	})
}

func (e *SessionDestroyer) ExecuteSettingsPostPersistHook(_ http.ResponseWriter, r *http.Request, params settings.PostHookPostPersistExecutorParams) error {
	return otelx.WithSpan(r.Context(), "selfservice.hook.SessionDestroyer.ExecuteSettingsPostPersistHook", func(ctx context.Context) error {
		revoked, err := e.r.SessionPersister().RevokeSessionsIdentityExcept(ctx, params.Updated.ID, params.Session.ID)
		if err != nil {
			return err
		}
		e.traceRevoked(ctx, revoked, params.Updated.ID, params.Session.ID)
		return nil
	})
}

// traceRevoked records that this hook deactivated other sessions of the
// identity. This is the event that lets operators attribute a "kicked out on
// the other device" report to the revoke_active_sessions hook and to the
// session whose login (or recovery / settings change) triggered it.
func (e *SessionDestroyer) traceRevoked(ctx context.Context, revoked int, identityID, keepSessionID uuid.UUID) {
	if revoked == 0 {
		return
	}
	trace.SpanFromContext(ctx).AddEvent(events.NewSessionsRevokedByHook(ctx, KeySessionDestroyer, revoked, identityID, keepSessionID))
	e.r.Logger().
		WithField("event", events.SessionsRevokedByHook.String()).
		WithField("hook", KeySessionDestroyer).
		WithField("identity_id", identityID).
		WithField("kept_session_id", keepSessionID).
		WithField("revoked_count", revoked).
		Infof("Revoked %d other session(s) of the identity via the %s hook; sessions on other devices are no longer valid.", revoked, KeySessionDestroyer)
}
