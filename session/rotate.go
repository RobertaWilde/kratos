// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"net/http"

	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/herodot"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/x"
	"github.com/ory/kratos/x/events"
	"github.com/ory/x/otelx"
	"github.com/ory/x/sqlcon"

	"github.com/ory/pop/v6"
)

// rotationConfig holds the policy for a single RotateSession call.
type rotationConfig struct {
	// revokeOtherSessions enables concurrent-login control: besides the
	// predecessor credential presented by the request, every other active
	// session of the identity is revoked after the rotated session is stored.
	revokeOtherSessions bool
}

// RotateOption configures session rotation.
type RotateOption func(*rotationConfig)

// WithRevokeOtherSessions enforces a single active session per identity by
// revoking all other active sessions of the identity when the rotated session
// is persisted. The rotated session itself is always kept active.
func WithRevokeOtherSessions() RotateOption {
	return func(c *rotationConfig) {
		c.revokeOtherSessions = true
	}
}

// RotateSession mints a brand-new session identity for an authenticated
// session after a successful authentication event (password login, OIDC
// login or AAL/MFA upgrade).
//
// The session credential carried by the request (the predecessor, i.e. the
// session that an attacker could have pre-planted for session fixation) is
// looked up and revoked in the same database transaction that inserts the
// rotated session. The rotation is therefore atomic: if persisting the new
// session or revoking the predecessor fails, the transaction is rolled back,
// the previous session stays as it was and no new session is returned to the
// caller, so the login fails closed instead of issuing a credential whose
// replacement did not happen.
//
// The returned session has a new ID, token and logout token while preserving
// the authenticated state (identity, AAL, AMR, timestamps and expiry). The
// caller persists/issuing the returned session through the normal
// UpsertSession / IssueCookie path; the insert performed here makes that
// follow-up an idempotent update.
func (s *ManagerHTTP) RotateSession(ctx context.Context, r *http.Request, current *Session, opts ...RotateOption) (rotated *Session, err error) {
	ctx, span := s.r.Tracer(ctx).Tracer().Start(ctx, "sessions.ManagerHTTP.RotateSession")
	defer otelx.End(span, &err)

	if current == nil {
		return nil, errors.WithStack(x.PseudoPanic.WithReasonf("cannot rotate a nil session"))
	}
	if current.IdentityID.IsNil() && current.Identity == nil {
		return nil, errors.WithStack(ErrNoIdentityForRotation())
	}

	cfg := &rotationConfig{}
	for _, o := range opts {
		o(cfg)
	}

	// Resolve the predecessor session from the credential the client presented
	// on this authentication request. This is the session that must be
	// invalidated immediately after the rotation.
	var predecessor *Session
	if token := s.extractToken(r.WithContext(ctx)); token != "" {
		prior, ferr := s.r.SessionPersister().GetSessionByToken(ctx, token, ExpandNothing, identity.ExpandNothing)
		switch {
		case ferr == nil:
			predecessor = prior
		case errors.Is(ferr, sqlcon.ErrNoRows()):
			// The token does not match a stored session (e.g. a bearer token of
			// a different flow). There is no predecessor to revoke.
		default:
			return nil, errors.WithStack(ferr)
		}
	}

	rotated = current.CloneForRotation()
	if rotated.IdentityID.IsNil() && rotated.Identity != nil {
		rotated.IdentityID = rotated.Identity.ID
	}
	// Record the device of the rotating request on the new session.
	rotated.SetSessionDeviceInformation(r.WithContext(ctx))

	var revokedPredecessorID uuid.UUID
	var revokedOtherCount int
	if txErr := s.r.TransactionalPersisterProvider().Transaction(ctx, func(ctx context.Context, _ *pop.Connection) error {
		// Insert the rotated session first; UpsertSession joins the surrounding
		// transaction because popx reuses the connection stored in the context.
		if err := s.r.SessionPersister().UpsertSession(ctx, rotated); err != nil {
			return err
		}

		if predecessor != nil && predecessor.ID != rotated.ID {
			// RevokeSession is idempotent: an already inactive or missing
			// predecessor is treated as successfully revoked.
			if err := s.r.SessionPersister().RevokeSession(ctx, rotated.IdentityID, predecessor.ID); err != nil {
				return err
			}
			revokedPredecessorID = predecessor.ID
			span.AddEvent(events.NewSessionRevoked(ctx, predecessor.ID, rotated.IdentityID))
		}

		if cfg.revokeOtherSessions {
			n, err := s.r.SessionPersister().RevokeSessionsIdentityExcept(ctx, rotated.IdentityID, rotated.ID)
			if err != nil {
				return err
			}
			revokedOtherCount = n
		}

		return nil
	}); txErr != nil {
		span.RecordError(txErr)
		s.r.Logger().
			WithRequest(r).
			WithError(txErr).
			WithField("identity_id", rotated.IdentityID).
			WithField("rotated_session_id", rotated.ID).
			Warn("Session rotation failed; the login is aborted and no new session is issued.")
		return nil, errors.WithStack(txErr)
	}

	span.SetAttributes(
		attribute.String("session.id", rotated.ID.String()),
		attribute.String("identity.id", rotated.IdentityID.String()),
		attribute.String("session.rotation.predecessor_id", revokedPredecessorID.String()),
		attribute.Int("session.rotation.revoked_other_sessions", revokedOtherCount),
	)
	span.AddEvent(events.NewSessionRotated(ctx, rotated.ID, rotated.IdentityID, revokedPredecessorID))

	s.r.Logger().
		WithRequest(r).
		WithField("session_id", rotated.ID).
		WithField("identity_id", rotated.IdentityID).
		WithField("predecessor_session_id", revokedPredecessorID).
		WithField("revoked_other_sessions", revokedOtherCount).
		Info("Session identity rotated after successful authentication; the previous session was invalidated.")

	return rotated, nil
}

// ErrNoIdentityForRotation is returned when rotation is attempted for a
// session that has no associated identity.
func ErrNoIdentityForRotation() *herodot.DefaultError {
	return herodot.ErrInternalServerError().WithID("session_rotation_no_identity").
		WithError("cannot rotate a session without an identity").
		WithReason("Session rotation requires an authenticated identity.")
}
