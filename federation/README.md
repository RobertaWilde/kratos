# Federated Logout Consistency

This package implements the cross-domain revocation path used by Kratos when a
user logs out or an IdP generation is switched. The old logout path revoked only
the session token presented to the current domain. A session on another domain
could therefore remain active until its own expiry.

The consistency rule is simple: a logout or IdP switch advances one monotonic
revocation epoch for the identity, revokes every local session in the same
database transaction, and writes a durable revocation event plus one outbox
delivery per peer domain. Peer domains verify the signed event, deduplicate it
by event ID, ignore older epochs, and revoke their local sessions.

## Request flow

```text
Domain A logout
  -> Coordinator.Logout
     -> BEGIN
        -> advance federation_revocation_watermarks.epoch
        -> insert federation_revocation_events
        -> UPDATE sessions SET active=false WHERE identity_id=? AND nid=?
        -> insert federation_revocation_deliveries for configured targets
     -> COMMIT
  -> Dispatcher.RunOnce
     -> claim due delivery (atomic status CAS)
     -> sign canonical event with the shared HMAC keyring
     -> POST JSON to each peer /federation/v1/revocation/events
  -> Domain B Handler
     -> verify HMAC and event expiry
     -> insert receipt / compare watermark epoch
     -> revoke B's sessions for the resolved identity
```

The HTTP receiver is `POST /federation/v1/revocation/events`. It is registered
on the public router and excluded from CSRF because authentication is provided
by the HMAC signature rather than a browser CSRF token.

## Durability and retry

The outbox is the source of truth for propagation. A failed peer call does not
roll back the local logout: the user is already signed out on the originating
domain and the local sessions are already inactive. The dispatcher retries
pending and retrying deliveries with exponential backoff capped at five minutes.
A worker recovers deliveries left in `sending` by a crashed process, and the
hourly reconciler scans retained events, adds missing target deliveries, and
recovers stale claims. Events and receipts are retained for 30 days by
default, which covers a seven-day outage or replay window with margin.

Concurrent IdP switches use distinct idempotency keys and a database-backed
monotonic watermark. Each transaction increments the epoch atomically; a
replayed logout token reuses the same deterministic event key and returns the
existing event instead of creating a second revocation generation.

When a peer domain or the upstream IdP endpoint is unavailable, session
validation and local logout remain available. The failure is represented by
retryable delivery state and `last_error`; recovery is automatic when the
remote endpoint returns. New federated logins still require the normal IdP
authentication path; this component does not call the IdP on the session
validation hot path.

## Session validation latency

`/sessions/whoami` and `SessionActiveForRequest` continue to use the existing
indexed `sessions.token` lookup. Revocation is enforced by the `active` column
updated in the logout transaction; the validation path makes no remote IdP or
cross-domain HTTP call.

The repository includes `session/federation_performance_test.go`, which warms
the SQLite-backed validation path and asserts the measured P99 is below 20 ms,
and `session/sync/real_path_test.go`, which asserts the requested 30 ms gate.
In the development container, 300 sequential checks reported approximately
`p50=28µs`, `p99=130µs`, and `p999=200µs`; the 500-sample sync gate reported
`p99≈135µs`. Production P99 still depends on database latency and connection
pool placement; the design adds no remote IdP or cross-domain round trip to
the validation hot path.

## Configuration

Each participating Kratos deployment should configure the same HMAC secret as
the first `secrets.default` value and list the other domains as targets.

```yaml
secrets:
  default:
    - "replace-with-a-long-shared-federation-secret"

federation:
  logout:
    enabled: true
    propagation_timeout: 10s
    request_timeout: 3s
    dispatch_interval: 1s
    reconcile_interval: 1h
    retention: 720h
    targets:
      - key: domain-b
        domain: b.example.com
        endpoint: https://b.example.com/federation/v1/revocation/events
      - key: domain-c
        domain: c.example.com
        endpoint: https://c.example.com/federation/v1/revocation/events
```

The Kratos server starts the propagation worker when
`federation.logout.enabled` is true or at least one target is configured. The
logout handler always uses the coordinator to revoke all sessions for the
identity and record the local revocation event; target rows are created from
the current configuration.

For deployments where domain B uses a different Kratos identity UUID for the
same federated user, wire `federation.WithIdentityResolver` to map
`(federation_id, subject)` to B's local identity IDs. The registry currently
uses the event identity directly when no resolver is configured, which is the
correct mode for domains sharing one Kratos network/database.

## Verification

```bash
go test ./federation/... -count=1
go test ./selfservice/flow/logout -count=1
go test ./session/sync -count=1 -v
go test ./driver/config -run TestFederationLogoutConfig -count=1 -v
node --test session/sync/client.test.mjs
go test ./persistence/sql/migratest -run TestMigrations_SQLite -count=1
```

The focused tests cover the original A-logged-out/B-still-active failure mode,
concurrent IdP switch epochs, a simulated seven-day peer outage with retry and
recovery, HMAC rejection, SQLite migration, SQL idempotency, a real HTTP
outbox delivery between two coordinators, two complete Kratos registries over
loopback HTTP with B-domain sync state changing to 401, and the browser client
coordination protocol.
