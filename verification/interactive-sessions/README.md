# Private interactive sessions

The owner and console support a private interactive-session lifecycle through
an injected `CastleSupervisor` and a trusted `ScopeResolver`. The default
composition reports unavailable. Hosted installations refuse these routes.
The [private Castle recipient](../../docs/operations/castle-recipient.md) adds an
explicit C0 synthetic lifecycle profile with a durable receiver journal and an
independent online permit watchdog. A qualified real runtime and protected Keep
composition are required for live interactive and continuation capability.

## Authority and persistence

An operator opens a session for a current started Job with its exact generation,
worker attempt and enrolled target revision. The resolver supplies the
current authorized principal, target enrollment, private scope and protected
state owner. Sovite reads the Job, grant, input and checkpoint classes, workload,
instance and fence from existing owner state. It reuses the lease-service
currentness, runtime limits, cancellation, provider and policy checks. A
session remains bound to that exact worker attempt. Resume creates a fresh
runtime attempt inside the existing current worker lease.

The existing schema 10 `platform_metadata` and audit authority lock serve the
bounded session records, operation records and one-session-per-worker-attempt
binding. No schema migration is necessary. A transition commits its exact
operation identifier, request digest, expected revision, runtime attempt and
turn identity before contacting the supervisor. Duplicate keys observe their
recorded operation. A crash or uncertain reply leaves durable pending or
unknown state. The only recovery action is observation of the original
operation identifier through `reconcile`; a fresh external effect requires a
confirmed lifecycle and a new authorized operation. Unknown state prevents
further transitions and a new session for the same worker attempt.

The qualified supervisor must reserve each operation identity durably at its
recipient. It checks the operation authorization before each effect and
continuously checks the resident runtime's attempt authorization while it is
active. The latter remains current after an operation acknowledgement, and
expires on suspend, closure, uncertainty or underlying lease revocation. A
production cross-process adapter must supply equivalent online authorization
and stop/reconciliation semantics across supervisor or control restarts. A
reconciliation acknowledgement must describe the exact observed operation and
runtime state. It may leave an unresolved session held if the prior effect or
runtime state cannot be confirmed.

The operator supplies a protected input receipt and digest for a turn. The
resolver verifies the exact current owner, class, scope, session, Job and runtime
attempt. The input receipt is consumed once per session on durable intent.
Suspend publishes a checkpoint only after verifying its exact owner receipt,
content digest, checkpoint class, scope, Job, runtime attempt and operation
identity. Resume rechecks the most recent checkpoint. Browser responses and
audit records contain bounded references and lifecycle metadata. Native handles,
lease fences, task content and arbitrary recipient responses remain private.

## Operator surface

The existing authenticated console exposes capability, session list, open,
status, transition and reconciliation routes. The Sessions page selects a
started task and enrollment, shows owner authorization, runtime and turn
identity, and exposes attach, protected turn, suspend, resume and close when
permitted. Pending and unknown effects display their exact operation identifier
and reconciliation action. Cookie mutations use the existing origin check.
The interface has no terminal or direct provider transport.

## Verification

The credential-free integration tests use actual SQLite/PostgreSQL owner rows,
real operator API authentication, synthetic protected owner receipts and a
synthetic supervisor. The browser smoke uses the same API and a disposable
localhost fixture, including an applied attach with a lost acknowledgement,
explicit reconciliation and a second unavailable-default fixture.

```bash
pytest tests/test_interactive_sessions.py tests/test_migrations.py
node tests/browser/session_console_smoke.mjs
```

Set `SOVITE_TEST_POSTGRES_URL` to an owned disposable PostgreSQL instance for
PostgreSQL coverage. The browser runner accepts `SOVITE_PYTHON`,
`PLAYWRIGHT_MODULE` and `SOVITE_CHROMIUM` to select the local runtime and Chromium.

Qualification of a real session runtime, protected state owner integration,
checkpoint transfer and cross-host session access remain separate operational
acceptance requirements.
