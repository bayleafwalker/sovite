# Private Castle recipient

This profile provides a concrete recipient and online owner permit protocol for the
private interactive-session API. The initial recipient is `synthetic-c0-v1`. It
creates a process-local synthetic resident, acknowledges receipt metadata and
closes that resident. It only accepts a started demo Job with exact C0 input and
output classes and no tools. The capability response declares terminal,
inference, checkpoint and cold resume unavailable. These limitations apply even
when a SIG pilot environment is available.

## Ownership and wire protocol

Keep retains the existing Sovite session, Job, grant, current lease, protected
scope and input receipt authorities. Castle receives a closed operation containing
its exact operation ID, immutable request digest, session, worker attempt binding,
runtime attempt, optional turn and receipt reference. The envelope contains the
hash of the lease fence. The raw fence, task, input content, provider credentials,
checkpoint bytes and resource capabilities are kept within their designated owners.
The existing `ScopeResolver` must be explicitly installed on the control service.
The [private Keep C0 owner](keep-owner.md) supplies a concrete persisted enrollment
and bounded material receipt implementation for this synthetic profile. A browser
or the Castle recipient cannot create its own protected scope or receipt.

Use two dedicated bearer credentials and pinned HTTPS peers, with neither peer
accessible from a public ingress. The `CastleSupervisorClient` uses the recipient
credential for four private endpoints beneath `/internal/castle/v1`.

| Endpoint | Contract |
| --- | --- |
| `POST /capability` | Closed synthetic C0 capability projection. |
| `POST /transition` | Exact owner operation, durable intent before any effect. |
| `POST /reconcile` | Identical operation and observed acknowledgement, or null. |
| `POST /resident` | Exact principal/session/binding/attempt and a bounded resident/absent/unknown observation. |

Castle uses the other credential exclusively for `POST /internal/castle/v1/permit`
on the existing owner API. For an effect, the permit request includes the exact
operation ID and canonical operation digest, principal, session, binding digest,
current runtime attempt and fresh nonce. The owner reconstructs and compares the
committed pending operation, verifies the current scope and any protected receipt,
and rechecks existing execution authorization under the authority lock. In a
resident check, the operation fields are null and the owner independently verifies
that the exact runtime attempt is still current. Every result is nonce-bound and
its lifetime is capped at two seconds and the existing lease/deadline. The permit
endpoint cannot renew a lease, change policy, read raw artifacts, or authorize a
separate operation. Recipient credentials and control credentials must be distinct
from all normal operator, caller, execution and native harness identities.

The recipient checks the owner before applying an effect. A resident refreshes
within a quarter second or half the remaining permitted lifetime, whichever is
shorter, with a one-second HTTP deadline bounded by the previous permit expiry.
Elapsed transport time consumes the permit. The initial profile fixes these
upper bounds in source, with no operator-configurable extension. Denial, timeout
or malformed response removes the synthetic resident. A fresh reply cannot revive an expired resident.
This watchdog runs in the separate recipient ASGI process, independently of the
initiating control request. Closing the recipient process destroys its synthetic
residents. One recipient owns an exclusive journal directory, mode 0700, with a
mode 0600 SQLite database and durable intent/acknowledgement records. A repeated
operation is observation only. A changed operation under an existing ID is
refused. An unresolved intent survives restart without redelivery. A previous
active acknowledgement cannot establish a resident after restart. Recovery from
lost control response is possible when exact prior acknowledgement and current
resident evidence still agree. Otherwise the owner holds the operation uncertain.
`state` remains the last acknowledged lifecycle operation; `runtime_observation`
provides a separate current recipient observation when reading a session.

## Commission a disposable C0 recipient

The default control installation remains unavailable. Compose explicitly with an
owner scope implementation whose current `resolve` and `receipt` calls verify the
actual enrollment and protected receipt metadata. Construct `CastleSupervisorClient`
with the recipient's fixed HTTPS origin, recipient-only token and `pinned_ca` for
its reviewed trust root. Inject it into `InteractiveSessionOwner`, then into the
existing `create_app(..., interactive_session_owner=owner)` constructor. The
control process needs `SOVITE_CASTLE_OWNER_TOKEN` and
`SOVITE_CASTLE_RECIPIENT_TOKEN`; the route refuses an incomplete composition or
reused credentials. A hosted installation cannot enable these routes.

Start one process using `python -m sovite.castle_recipient`. Supply these settings
through the site secret and deployment owners. The recipient binds loopback by
default on HTTPS port 8443. Use a single private bind and one persistent exclusive
journal per recipient. The control client needs only its fixed recipient origin.

| Recipient setting | Value |
| --- | --- |
| `SOVITE_CASTLE_RECIPIENT_TOKEN` | Dedicated recipient-only credential |
| `SOVITE_CASTLE_OWNER_TOKEN` | Dedicated owner permit-only credential |
| `SOVITE_CASTLE_OWNER_ORIGIN` | Fixed HTTPS origin of actual Sovite owner |
| `SOVITE_CASTLE_OWNER_CA` | Owner CA file |
| `SOVITE_CASTLE_JOURNAL` | Existing parent with a private journal directory |
| `SOVITE_CASTLE_TLS_CERT` / `SOVITE_CASTLE_TLS_KEY` | Recipient TLS identity files |
| `SOVITE_CASTLE_BIND` | Optional private bind address |

The recipient has no Kubernetes, provider, object storage, raw Git, repository
or Sovite database credential. Ensure its network policy permits only the owner
permit endpoint and authenticated control traffic. Establish owner-only journal
retention and backup before long-term commission. A restore may never create or
revive a resident. Credentials and private journal files belong to designated site
owners.

## SIG and Keep continuation

The [pilot](../runtime-pilot.md) qualifies disposable fixed-input SIG sandbox
claims and Substrate actors independently. It uses separately reviewed Job identity,
short-lived management authority, an isolated guest and independent observation.
The current SIG pause removes its backing pod without a PVC. A continuing session
requires a validated Keep-owned checkpoint and fresh attempt-bound authorization.
The pilot does not supply an interactive attach contract, validated Keep checkpoint
reader, or a separately qualified provider/tool boundary. A production Castle
adapter must bind each operation to exact current sandbox/pod owner identity, stop
or destroy the exact guest when permits expire even after supervisor death, and
independently establish its absence. A cold successor needs a new attempt,
current owner receipt for exact checkpoint digest/class/scope and lineage, and
fresh provider, resource and state admission. Substrate memory restoration needs
its own independently qualified revocation, snapshot ownership and guest cleanup.
These are capability prerequisites for enabling the corresponding action; the
concrete C0 recipient does not implement any of those external effects.

## Verification

```bash
pytest tests/test_castle_recipient.py tests/test_interactive_sessions.py tests/test_provider_effects.py tests/test_migrations.py
```

Set `SOVITE_TEST_POSTGRES_URL` to an owned disposable PostgreSQL instance to run
both owner databases. The tests use real control/recipient ASGI routes and actual
owner persistence with a synthetic scope/receipt fixture and in-process transport.
They exercise concurrency, exact changed identity refusal, bounded partition
revocation, current scope withdrawal, actual Job cancellation, response loss,
receipt-only turn, receiver restart and a delayed operation permit that holds the
owner unknown without reissuing the effect. Live qualification still requires TLS and network
partition tests in the site, protected Keep composition, and independently
witnessed isolated runtime cleanup before enabling an external backend.
