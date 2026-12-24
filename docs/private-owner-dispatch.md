# Private owner dispatch composition

`DispatchCoordinator` supplies a private source seam for preference-routed work.
No application startup path or HTTP endpoint constructs it. Existing Jobs
remain pinned to their admitted grant, generation, model, and harness. Saved
route preference revisions supply ordering, structured release selection and
bounded priority overrides. Preview observations are excluded from admission.

Composition requires four owner interfaces.

1. `OwnerProofResolver.resolve_occurrence` verifies the authenticated logical
   occurrence, exact task digest, input class, principal, work item, workspace,
   repository, run, invocation, attempt, active owner lease and fence. The
   digest is `sovite.db.digest(task)`, over canonical JSON. A successful answer is
   the same typed `OwnerOccurrenceProof`. The later `resolve` operation verifies
   an `OwnerRunProof` bound to the exact admitted Job, task digest and current
   Sovite execution fence as well as that external owner identity. Static proof
   fields supplied by a caller do not establish this authority.
2. `EvidenceResolver.resolve_occurrence` resolves the current installed grant
   and its exact model/harness, provider entitlement, family/class, qualified
   structured release, billing basis, expiry and conservative hold amount. The
   coordinator applies ordinary current owner grant/class/generation/qualification
   authorization, binding inhibition and provider effect policy before selecting
   it. `resolve` and `recheck` supply the same exact evidence for the admitted Job
   at execution. Evidence carries no credentials.
3. `CommitmentBudget` adapts to the shared Vuoro budget owner. `reserve` and
   `reconcile_reserve` accept the authenticated occurrence proof before admission
   or the exact run proof for a legacy pinned Job. `mark_dispatched` and
   `reconcile_dispatched` require the later run proof and the same confirmed
   reservation. Each operation must verify the live owner scope and apply its
   supplied immutable key idempotently. `DispatchRefused` is reserved for a
   positively established pre-effect refusal. A timeout or missing status is
   ambiguous and cannot advance the route. No additional budget owner is created.
4. A scoped worker adapter executes the exact owner Job only when the coordinator
   invokes its `dispatch`. It calls the supplied authorization callback before
   provider entry and at subsequent provider boundaries, and commits the terminal
   state through the existing owner lease and artifact operations. The coordinator
   returns bounded status and Job identity; result content is stored by the owner.

## Admission and execution

Call `coordinator.admit(proof, task)` with a resolver-authenticated occurrence.
The journal captures the immutable preference revision and ordered, qualified
candidate identities. A captured trial candidate needs its window to remain
active immediately before a fresh budget reserve. Expired ready candidates are
skipped without a reserve; pending or held reservations retain their original
identity and follow ordinary reconciliation. The scope of the logical occurrence includes the
principal, workspace, repository, work item and occurrence ID. A changed
payload, run, attempt or lease is rejected for the same occurrence. A positively
refused reservation can advance to the next captured grant, including when the
original reserve-status operation explicitly confirms that refusal. Raw lease
and fence identities are represented in the journal by their binding digests. The chosen candidate
must be freshly and exactly resolved again before the normal `Platform.submit`
transaction. The reserved occurrence, exact Job input and stable submit identity
are bound atomically in that existing transaction. Replays recover the same Job.

Only an explicitly composed private owner lease service may claim a routed Job.
The existing `LeaseService` supports an internal `dispatch_occurrence_key` scope.
Ordinary local and remote selection excludes these Jobs. The private owner
adapter acquires its exact Job through that scoped service, obtains authenticated
run proof including the actual lease fence and invokes `coordinator.dispatch`.
For a model-gateway route, the execution capability is issued to the injected
worker only after the confirmed budget mark and durable worker-entry claim.
Native recipient and remote worker endpoints still require separate qualified
owner composition before they can execute routed work.

Both admission and dispatch journals are in `platform_metadata`, serialized
by the existing database authority lock. Reserve and mark each have a durable
pending state before their owner operation. An uncertain or interrupted response
is recovered only by querying the original operation key and rechecking the
same current owner scope, evidence and fence. If status cannot be positively
confirmed, the occurrence or attempt remains held. No fresh policy selection,
new reservation, second mark, or worker entry can arise from that uncertainty.
The worker-entry claim itself is durable before execution. If its result is
uncertain, automatic provider re-entry is refused. A completed dispatch returns
no raw result; the ordinary owner artifact remains the content authority.

Legacy already-admitted Jobs can still use the private dispatch seam. This
requires an owner resolver that confirms that exact attempt before provider
entry. They are never rebound to a different grant, including after a refusal.

## Time-bounded model trials and offer observations

A route may include an explicit `trial` object in its saved versioned
preferences:

```json
{
  "id": "model-trial-q1",
  "starts_at": 1798761600,
  "ends_at": 1801440000,
  "basis_points": 1000
}
```

The interval is start-inclusive and end-exclusive. `basis_points` is an integer
from 0 through 10000. Admission hashes the authenticated logical occurrence's
principal, workspace, repository, work item and occurrence ID together with the
stable trial ID. It does not use task text, model output or provider calls. The
same occurrence gets the same cohort on replay. A route outside its time window
or outside its cohort is removed before owner evidence resolution and cannot
become a trial fallback. The occurrence journal captures the policy revision
and route snapshot, so later preference edits do not change a captured replay.
Existing routes without `trial` retain their existing selection behavior.

The route console has no authenticated occurrence proof. It therefore labels a
trial candidate as conditional and requires actual owner admission to make the
cohort decision; it does not claim that a previewed candidate will be admitted.
Legacy already-admitted jobs without an occurrence binding cannot enter a
trial route.

Operator observations may include a time-bounded `offer` with kind
`unit_cost_reduction`, a 1–100 integer percentage, source provenance, explicit
billing basis, and observed/expiry epochs. For example, an operator could
record a **public-source DeepSeek offer observation** as a 50% unit-cost
reduction for an explicitly named eligible API billing basis, with the public
offer page and its checked interval in `provenance`, `observed_at` and
`expires_at`. This illustrates how to record a claim; it does not assert that a
particular promotion is currently available. The console displays its source,
basis and freshness window. Offer observations do not alter reservation
amounts, establish entitlement, or qualify a model; only injected current
owner evidence and shared budget authority can do that.

## Remaining production composition

The unit and integration fixtures use distinct concrete installed grants,
SQLite and PostgreSQL, a scoped synthetic owner resolver and a synthetic shared
budget. The live Vuoro reserve/status/mark service and scoped provider credential
resolver are absent. Deployment must supply and qualify those actual owner
interfaces, including native recipient authorization and fault recovery. Keep
application startup and the ordinary execution API independent of this private
seam until those dependencies are available.

`sovite.vuoro_commitment_budget.VuoroCommitmentBudget` is the public-source
transport implementation for that seam. It requires an installed per-proof
context resolver. Each result binds a budget, profile credential reference,
explicit SSL context, HTTPS origin/environment, and owner-enrolled provider and
budget route to the exact principal, workspace, repository, work item, run,
attempt, lease and fence in the proof. A route is never inferred from saved user
policy. The adapter uses the released `vuoro-client` invocation API with a
custom TLS transport (no environment proxy trust and no redirects), performs
the client's authenticated environment handshake, and does not expose bearer
values.

Reserve calls `budget.reservation.reserve-v1` with the coordinator reserve key
as its Vuoro idempotency key and the decimal string work item ID. Only exact
owner-confirmed 409 `insufficient-headroom` or `unknown-spend`, and 422
`unknown-route`, become pre-effect refusals. Mark calls
`budget.reservation.mark-dispatched-v1` with the exact reservation and stable
dispatch key. Lost responses are reconciled only through
`budget.reservation.operation-receipt-v1`, with no idempotency key on the read
and the original operation key in its exact query. A scoped 404 means unknown;
it never authorizes another reserve or mark. This source adapter remains
uncomposed until an installed owner enrolls the real credentials, budget, scope,
route, environment and TLS trust.

The installed resolver binds each exact operation key and grant to durable owner enrollment. A receipt must confirm `held` for reserve or `dispatched` for mark and report `cancel_requested: false` before routing advances. This also applies to a successful write response, since replay may return a historical result. Missing receipts stay unknown.

### Enrolled Vuoro Cloud budget dispatch

An explicitly installed `CloudCommitmentBudgetContext` selects the optional
Cloud adjunct instead of the direct owner client. Its `BudgetDispatchScope`
represents the owner-managed `budget-dispatch-scope/v1` enrollment. The exact
scope digest is carried in both authenticated occurrence and run proofs as
`budget_dispatch_scope_digest`, and becomes part of the durable lineage and
signed route-evidence scope. Proofs without this field retain their original
lineage digests. The trusted proof resolver must verify the live lease ID and
generation, the owner enrollment and the mapping from the local Sovite caller
to the external principal. The installation must also enroll the precise
execution grant and budget route. The external OAuth client/grant is bound
separately because it is an identity of the Cloud resource, while the Sovite
grant authorizes an execution route. No user policy supplies these bindings.
The supported repository identifier must satisfy both the enrolled Cloud scope
and the current Vuoro assertion verifier (`[a-z0-9][a-z0-9._-]{0,127}`).

The context fixes the exact HTTPS MCP resource URI, dedicated CA PEM, AS
issuer and Ed25519 public key/key ID, environment, credential reference and
resolver, and optionally the qualified catalog revision. The resolver supplies
an access token for that resource, client, grant, workspace, principal epoch
and `vuoro:work.claim` scope. The transport verifies the signature and claims
before sending; the Cloud resource independently checks current OAuth grant,
workspace role, repository admission and mutation freeze, obtains a fresh
owner authorization observation and rechecks the grant before issuing the
body-bound dispatch assertion. The budget owner again checks current
scope/enrollment/lease before any effect. No generic budget authority or
access to status, cancel, finish or unrelated operations is required.

The client sends `budget-dispatch-request/v1` only to the exact resource's
`/budget-dispatch/v1` adjunct, with matching `X-Request-ID` and invocation
correlation. TLS trust is restricted to the installed CA, proxy trust and
redirects are disabled, and the response is bounded with an exact matching
`invocation-result/v1` envelope. Stable reserve and mark keys and the
receipt-only reconciliation rules above apply to both transports. A proof with
an enrolled adjunct scope cannot select the direct-owner transport; an
unavailable or ambiguous outcome leaves the attempt held for reconciliation.

Deployment requires the released Vuoro budget owner and service with the
explicit scoped verifier, the immutable budget-enabled owner composition,
Cloud's opt-in adjunct release, an owner-managed enrollment and qualified
resource path, and installed proof/context resolvers with independently
provisioned exact access-token and TLS trust. Application startup remains
independent of this optional composition.



## Installed owner evidence snapshots

`OwnerRouteEvidence` is an optional private Keep-side implementation of the
coordinator's evidence resolver. Its installed enrollment binds a distinct
Ed25519 public key, attestor ID, installation ID, principal, workspace,
repository and allowed grant IDs. Exactly one attestor is enrolled for that
scope; ambiguity or absent enrollment is refused. Hosted composition and
ordinary operator policy edits have no publication path. The signing key and
upstream account observations remain with the independent attestor.

For an authenticated occurrence or its actual routed running Job proof, the
attestor computes `route_evidence_scope(proof, input_class)`. The scope digest
binds the authenticated run, attempt, invocation, logical occurrence, input
class, generation, task digest, lease and fence. Raw task, lease and fence
strings are not stored in the signed snapshot. The attestor supplies a complete
signed `sovite.owner-route-evidence/v1` payload with installation, issuer,
scope digest, generation, positive monotonic revision, observation/expiry
epochs and a bounded list of candidates. Every candidate has the
`TrustedRouteEvidence` fields plus distinct SHA-256 reference fields for the
verified qualification, account entitlement and pricing observations. The
attestor establishes these owner facts before signing. A model's structured
release and class/family are owner-declared against the exact installed grant,
model and harness. The resolver never parses model display strings.

The whole canonical signed payload is stored under the existing database
authority lock with an audit event. Identical replay at the same revision is
idempotent. Stale and differing same-revision snapshots are refused. A higher
revision replaces the complete candidate set. An omission or empty set
revokes prior evidence. Invalid signatures, expiry, owner scope loss, new
configuration, grant inhibition or changed runtime binding fail closed. An
admitted occurrence cannot change its reserved quote or route identity when
new observations arrive.

The fixture establishes these boundaries using the existing real dispatch
coordinator, scoped lease service and SQLite/PostgreSQL owner transactions.
The deployed attestor, signed observation collection from provider account
and harness owners, and production credential enrollment are separate
installation requirements. The optional store issues no provider or budget
requests by itself.
