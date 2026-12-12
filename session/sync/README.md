# Multi-Tab Session Synchronization

This package provides the low-latency browser-state layer for the revocation
work implemented by `github.com/ory/kratos/federation`. Server-side session
validation remains authoritative: every state check reads the indexed
`sessions.token` row and rejects an inactive session. This package adds the
signals and polling protocol needed for open tabs to react immediately when
another tab or another domain completes logout.

## Endpoints

- `GET /sessions/sync/state` performs the lightweight session check without
  expanding the identity and returns `active`, `identity_id`, `session_id`,
  a process-local revocation epoch, and server time.
- `GET /sessions/sync/events` is an SSE stream. It authenticates the request,
  subscribes to the identity's revocation hub, sends the current state, and
  sends a `revoked` event when local or federated logout is committed.
- `GET /sessions/sync/client.js` serves the framework-agnostic browser client.

The state endpoint is safe to call from polling, visibility-change, and
focus handlers. It does not call an IdP or another domain on the validation
hot path.

## Browser integration

For a Kratos origin that serves the application, include:

```html
<script src="/sessions/sync/client.js" defer></script>
```

The bundled client uses `BroadcastChannel` for immediate same-origin
tab-to-tab delivery, `storage` events as a fallback, SSE when available, and
adaptive polling when SSE or the state endpoint is unavailable. It dispatches
`kratos:session:state`, `kratos:session:revoked`, `kratos:session:degraded`,
and `kratos:session:recovered` DOM events and also supports
`window.KratosSessionSync.create({ endpoint, on })`.

For a frontend on another origin, load the client from the Kratos URL and set
the base endpoint explicitly:

```html
<script
  src="https://auth.example.com/sessions/sync/client.js"
  data-endpoint="https://auth.example.com/sessions/sync"
  crossorigin="use-credentials"
  defer></script>
```

Cross-origin cookie requests require the Kratos CORS configuration to allow
the application origin and credentials, and the session cookie needs
`SameSite=None; Secure` when the frontend and Kratos are not same-site.
`BroadcastChannel` is origin-scoped, so cross-domain consistency is closed by
the signed federation outbox, the receiving domain's database revocation, and
the cross-domain tab's SSE/polling state check.

## Consistency and failure behavior

- A logout commits the atomic session revocation and federation event/outbox
  records before the hub notification is published.
- The hub is only a process-local fast path. SSE disconnects, pod restarts,
  and missed in-process notifications are covered by polling and by the
  federation reconciler and durable delivery retries.
- If the state check returns `503 session_state_unavailable`, the client enters
  degraded polling with exponential backoff and does not mark the session
  revoked from a transport failure alone. Sensitive operations must still call
  their protected Kratos-backed API, whose server-side validation returns
  `401` after revocation.
- A `401` from `/sessions/sync/state` is authoritative and immediately puts
  the client into the revoked state.

## Performance

`real_path_test.go` warms the SQLite-backed validation path and measures 500
`SessionActiveForRequest` calls. The gate is P99 below `30ms`; in the
development container the measured P99 was approximately `135µs`. The test
measures the real Kratos session manager rather than an in-memory fake.

The focused verification commands are:

```bash
go test -count=1 ./session/sync/...
go test -race -count=1 ./session/sync/... ./federation/...
node --test session/sync/client.test.mjs
```
