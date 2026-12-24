# Supervised native recipient guest boundary

The optional native permit profile now places the recipient HTTPS private
key and check-only owner permit credential in separate containers. The
native recipient and its subprocess still share their own process identity.
A compromised CLI could inspect that recipient's bearer, attempt state,
ledger and provider credential. A process-group kill cannot establish the
death of a detached guest. The synthetic credential probe deliberately
retains that positive same-UID control. A measured denied private-proc
mount under the existing container seccomp policy prevents treating nested
Bubblewrap as a portable recipient solution. This design does not require
changing host namespace permissions, adding capabilities or loosening
seccomp.

## Target trust boundary

Keep the current fixed HTTPS recipient, owner permit client, ledger, exact
configuration generation, job/attempt fence and execution proof in the
trusted supervisor. It must not execute a provider CLI or guest shell in its
own process identity. It authorizes each new dispatch with the existing
owner API, records durable intent and binds one admitted attempt to a single
runtime identity. A restart can reconcile that identity through a stable
operation key. It cannot mint a fresh effect after an uncertain launch.

The guest receives the one admitted input, exact harness/tool image digest,
model selection, input/output class and deadline. It receives a short-lived
attempt-local transport identity restricted to a closed guest protocol.
Neither the worker bearer, permit token, execution proof/fence, ledger,
control TLS key, owner state credentials nor Kubernetes management token is
mounted in that guest. Guest messages have a bounded schema and carry the
attempt ID, runtime identity, operation ID and a nonce or sequence. Status
must identify the actual enrolled runtime UID, not a reported guest name.
There is no general shell endpoint, proxy destination or caller-supplied
image. Only the supervisor can launch or stop that attempt.

| Authority | Placement |
| --- | --- |
| TLS ingress, recipient bearer, attempt proof, permit check and private ledger | Trusted recipient/supervisor |
| Sandbox or VM provisioning and conditional removal | Narrowly enrolled runtime owner with exact runtime UID and reviewed image/template |
| Provider credential, budget commitment, usage, current route and class | Trusted provider transport or independently enrolled attempt-scoped provider session |
| Task and approved tools | One guest under the runtime owner's placement, resource and network policy |
| Checkpoint and result | Keep/Castle state owner and current job owner via the existing receipt and disclosure checks |

## SIG and VM placement

The first general guest placement candidate is the [SIG Agent Sandbox
pilot](runtime-pilot.md). The optional [Castle SIG C0 placement](operations/castle-recipient.md)
implements this boundary for the fixed synthetic probe through the existing
Keep/Job/Castle owner permit, durable claim intent and exact runtime identities.
General production execution must retain these checks on the reviewed
SandboxTemplate, immutable guest image and RuntimeClass, and exact
SandboxClaim, Sandbox and backing Pod UIDs. It needs a
separate workload identity and namespaced controller authority sufficient to
create/inspect/delete those objects conditionally. The guest has no service
account token, host mount, shared PID namespace or trusted supervisor volume.
Use a new claim for each attempt, with an explicit CPU/memory deadline and
network policy that admits only the qualified guest control and provider
transport. No direct guest route to the owner check endpoint, control DB,
artifact store, Kubernetes API or unreviewed external destination.

For repository work the existing [native VM supervisor](native-vm-runtime.md)
already defines a protected native app-server, exact allocated guest binding,
model relay and bounded executor transport. It is a useful independent
backend for a trusted model-facing CLI with guest tools executed remotely.
Use its reviewed operator provisioning and owner inventory interfaces, with
current lease and budget checks; do not extend its SSH/executor credential to
the recipient or copy it into a generic sandbox. The existing source does
not yet provide a qualified general per-attempt VM allocation service. The
interactive [Castle supervisor interface](../sovite/interactive_sessions.py)
already records transition intent and owner authorization checks and can share
the same lifecycle/receipt boundary when an enrolled runtime is available.

## Provider route and state boundary

The preferred provider path holds the account credential outside the guest.
For raw inference it can use a fixed, authenticated per-attempt relay to the
reviewed provider origin and exact model. Bind permitted methods, model,
usage/account entitlement, request class, budget reservation and current
lease to every request. It must not provide generic HTTP CONNECT or forward
arbitrary destinations. Use the existing owner-backed execution/budget
admission and release checks. The provider still sees the admitted input class
and an authorized request; process termination cannot undo an upstream
accepted call.

Native subscription CLIs may require their native account authentication and
provider protocol. Qualify an honest supported supervisor transport or a
separately enrolled, expiring, one-attempt provider credential for each
harness before allowing its production execution. If the provider cannot
support that boundary, keep that route unavailable for production. The
Codex repository supervisor's established model/executor relay is a candidate
for Codex only. Claude and OpenCode qualification requires their actual
supported auth/transport rather than silently selecting a different harness
or provider. Never put a shared operator account refresh credential into an
untrusted guest. Independently validate the configured route and current
account/budget eligibility before every dispatch.

The supervisor sends state references through the existing Keep/Castle owner
checks. It releases bounded output only against the current permit and
owner-approved output class. A checkpoint may contain approved guest state,
never the supervisor ledger, live lease authorization, provider session or
mounts holding owner credentials. Restoring a checkpoint requires a new
admitted runtime attempt and fresh transport identity. Cross-host visibility
projects the attempt, runtime identity, state and bounded evidence receipts
through the existing owner, with no raw protected material in the console.

## Revocation and qualification

The current permit watchdog must drive both immediate denial of new guest/
provider requests and conditional removal of the exact runtime. Loss of the
owner, lease generation, provider entitlement, budget or pinned trust stops
further authorized effects. The supervisor closes the attempt transport,
requests termination, and waits for independent runtime absence or records
uncertainty. A lost create/close response is reconciled using exact runtime
identity and stable operation receipt, without dispatching a replacement
under a new key. The initiating owner decides settlement and disclosure.

Qualification requires the actual selected runtime, not a source flag.
Measure credential access from a hostile guest with positive same-UID
controls, including `/proc`, inherited descriptors, mounted paths, sockets,
TLS keys, proof/ledger, other attempts and provider-account state. Verify
revocation during a real partition, escaped/detached child termination,
wrong runtime UID/image, stale attempt/lease, duplicate launch, lost response,
checkpoint restoration, bounded result release and cleanup under competing
sessions. Measure approved egress and unauthorized destinations, owner
receipt and budget behavior, and the five-session resource baseline before
holding production material. Treat the current three-container recipient as
C0 credential-separation evidence only; it is not the supervised guest yet.
