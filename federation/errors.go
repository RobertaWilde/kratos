package federation

import "errors"

var (
	ErrIdempotencyConflict = errors.New("federation: idempotency key was used for a different event")
	ErrEventNotFound       = errors.New("federation: revocation event not found")
)
