// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql

import (
	"context"
	"fmt"

	"github.com/gofrs/uuid"
	"github.com/pkg/errors"

	"github.com/ory/pop/v6"
	"github.com/ory/x/otelx"
	"github.com/ory/x/sqlcon"

	"github.com/ory/kratos/selfservice/recoverytoken"
)

var _ recoverytoken.Persister = new(Persister)

func (p *Persister) CreateRecoveryTokenState(ctx context.Context, token *recoverytoken.Token) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.CreateRecoveryTokenState")
	defer otelx.End(span, &err)

	raw := token.TokenHMAC
	token.TokenHMAC = p.hmacValue(ctx, raw)
	token.NID = p.NetworkID(ctx)
	if token.State == "" {
		token.State = recoverytoken.StateIssued
	}

	if err := p.GetConnection(ctx).Create(token); err != nil {
		return sqlcon.HandleError(err)
	}

	token.TokenHMAC = raw
	return nil
}

// RedeemRecoveryTokenState atomically redeems a recovery token.
//
// The consume is a single guarded UPDATE: only a row in state 'issued' that
// has not yet expired matches. On READ COMMITTED backends two concurrent
// submissions of the same token therefore cannot both succeed - only the
// first UPDATE affects a row. If no row was affected, the row is looked up
// (without locking) to report the precise reason: unknown, already redeemed,
// expired, or superseded token.
func (p *Persister) RedeemRecoveryTokenState(ctx context.Context, rawToken string) (_ *recoverytoken.Token, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.RedeemRecoveryTokenState")
	defer otelx.End(span, &err)

	nid := p.NetworkID(ctx)
	now := p.r.Clock().Now().UTC()
	table := new(recoverytoken.Token).TableName(ctx)

	var token recoverytoken.Token
	var decision error
	if err := p.Transaction(ctx, func(ctx context.Context, tx *pop.Connection) error {
		var hmacs []string
		for _, secret := range p.r.Config().SecretsSession(ctx) {
			hmacs = append(hmacs, hmacValueWithSecret(rawToken, secret))
		}

		var consumed bool
		for _, hmac := range hmacs {
			//#nosec G201 -- table name is static
			count, err := tx.RawQuery(fmt.Sprintf(
				"UPDATE %s SET state = ?, used_at = ?, updated_at = ? WHERE token = ? AND nid = ? AND state = ? AND expires_at > ?",
				table,
			), recoverytoken.StateRedeemed, now, now, hmac, nid, recoverytoken.StateIssued, now).ExecWithCount()
			if err != nil {
				return err
			}
			if count == 1 {
				consumed = true
				break
			}
		}

		var found bool
		for _, hmac := range hmacs {
			if err := tx.Where("token = ? AND nid = ?", hmac, nid).First(&token); err != nil {
				if errors.Is(sqlcon.HandleError(err), sqlcon.ErrNoRows()) {
					continue
				}
				return err
			}
			found = true
			break
		}
		if !found {
			decision = errors.WithStack(recoverytoken.ErrTokenNotFound())
			return nil
		}

		if !consumed {
			// The row exists but the guarded UPDATE did not match: report the
			// precise state machine reason after committing. An
			// issued-but-expired token is lazily transitioned to 'expired'.
			if token.State == recoverytoken.StateIssued && !token.ExpiresAt.After(now) {
				//#nosec G201 -- table name is static
				if _, err := tx.RawQuery(fmt.Sprintf(
					"UPDATE %s SET state = ?, updated_at = ? WHERE id = ? AND nid = ? AND state = ?",
					table,
				), recoverytoken.StateExpired, now, token.ID, nid, recoverytoken.StateIssued).ExecWithCount(); err != nil {
					return err
				}
				token.State = recoverytoken.StateExpired
			}
			decision = recoverytoken.DecideRedemption(&token, now)
			if decision == nil {
				// The row appeared redeemable but the guarded UPDATE did not
				// consume it (e.g. it was inserted concurrently). Treat it as
				// not redeemable rather than reporting success.
				decision = errors.WithStack(recoverytoken.ErrTokenNotFound())
			}
			return nil
		}

		token.State = recoverytoken.StateRedeemed
		token.UsedAt.Valid = true
		token.UsedAt.Time = now
		return nil
	}); err != nil {
		return nil, sqlcon.HandleError(err)
	}

	if decision != nil {
		return nil, sqlcon.HandleError(decision)
	}

	return &token, nil
}

func (p *Persister) SupersedeRecoveryTokenStates(ctx context.Context, identityID uuid.UUID) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.SupersedeRecoveryTokenStates")
	defer otelx.End(span, &err)

	now := p.r.Clock().Now().UTC()
	//#nosec G201 -- table name is static
	return sqlcon.HandleError(p.GetConnection(ctx).RawQuery(fmt.Sprintf(
		"UPDATE %s SET state = ?, updated_at = ? WHERE identity_id = ? AND nid = ? AND state = ?",
		new(recoverytoken.Token).TableName(ctx),
	), recoverytoken.StateSuperseded, now, identityID, p.NetworkID(ctx), recoverytoken.StateIssued).Exec())
}

// ReissueRecoveryTokenState supersedes all issued tokens of the identity and
// creates the new token in a single transaction, so a reissue can never leave
// two redeemable tokens behind.
func (p *Persister) ReissueRecoveryTokenState(ctx context.Context, token *recoverytoken.Token) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.ReissueRecoveryTokenState")
	defer otelx.End(span, &err)

	nid := p.NetworkID(ctx)
	now := p.r.Clock().Now().UTC()

	raw := token.TokenHMAC
	token.TokenHMAC = p.hmacValue(ctx, raw)
	token.NID = nid
	if token.State == "" {
		token.State = recoverytoken.StateIssued
	}

	if err := p.Transaction(ctx, func(ctx context.Context, tx *pop.Connection) error {
		//#nosec G201 -- table name is static
		if err := tx.RawQuery(fmt.Sprintf(
			"UPDATE %s SET state = ?, updated_at = ? WHERE identity_id = ? AND nid = ? AND state = ?",
			token.TableName(ctx),
		), recoverytoken.StateSuperseded, now, token.IdentityID, nid, recoverytoken.StateIssued).Exec(); err != nil {
			return err
		}
		return tx.Create(token)
	}); err != nil {
		return sqlcon.HandleError(err)
	}

	token.TokenHMAC = raw
	return nil
}

func (p *Persister) GetRecoveryTokenState(ctx context.Context, rawToken string) (_ *recoverytoken.Token, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.GetRecoveryTokenState")
	defer otelx.End(span, &err)

	nid := p.NetworkID(ctx)
	var token recoverytoken.Token
	for _, secret := range p.r.Config().SecretsSession(ctx) {
		if err := p.GetConnection(ctx).Where("token = ? AND nid = ?", hmacValueWithSecret(rawToken, secret), nid).First(&token); err != nil {
			if errors.Is(sqlcon.HandleError(err), sqlcon.ErrNoRows()) {
				continue
			}
			return nil, sqlcon.HandleError(err)
		}
		return &token, nil
	}
	return nil, errors.WithStack(recoverytoken.ErrTokenNotFound())
}

// RecoveryTokenStatePersister returns the recovery token state persister.
func (p *Persister) RecoveryTokenStatePersister() recoverytoken.Persister {
	return p
}
