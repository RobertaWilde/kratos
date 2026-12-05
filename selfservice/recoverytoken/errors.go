// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package recoverytoken

import (
	"github.com/ory/herodot"
)

func ErrTokenNotFound() *herodot.DefaultError {
	return herodot.ErrNotFound().WithReasonf("unknown token")
}

func ErrTokenAlreadyRedeemed() *herodot.DefaultError {
	return herodot.ErrBadRequest().WithReasonf("The token was already used. Please request another token.")
}

func ErrTokenExpired() *herodot.DefaultError {
	return herodot.ErrBadRequest().WithReasonf("The token has expired. Please request another token.")
}

func ErrTokenSuperseded() *herodot.DefaultError {
	return herodot.ErrBadRequest().WithReasonf("A newer token was issued for this account. Please use the most recent token.")
}

func ErrTokenMalformed() *herodot.DefaultError {
	return herodot.ErrBadRequest().WithReasonf("The token is malformed.")
}

func ErrInsufficientEntropy() *herodot.DefaultError {
	return herodot.ErrBadRequest().WithReasonf("The token does not meet the minimum entropy requirement.")
}
