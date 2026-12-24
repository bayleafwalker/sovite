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
## Independent route evidence attestor

`RouteEvidenceAttestor` and the `sovite-route-evidence-attestor` command
implement the producer side of the private snapshot contract. Keep installs
the attestor as a separate owner process with its own Ed25519 signing key.
Its enrollment binds one installation, principal, workspace, repository and
set of grants. Upstream issuers have explicit public-key enrollments, exactly
one role per key, a validity interval, a bounded fact lifetime and a subset of
those grants. The attestor key and all fact issuer keys must be distinct.
There is no provider lookup, account login or credential resolver in this
producer.

Each upstream fact is a closed JSON object with `payload` and an Ed25519
`signature` (standard base64 of the signature over `sovite.db.canonical(payload)`).
The payload has exactly these fields:

- `schema` (`sovite.route-fact/v1`), `installation_id`, `issuer_id`, `role`.
- `scope_digest`, computed using `route_evidence_scope`, and the exact installed
  `generation`.
- `observed_at`, `expires_at` (UTC epochs).
- `route`, containing `grant_id`, `model_id`, `provider_model`, `model_adapter`,
  `model_family`, `model_class`, `harness_id`, `harness_capabilities` (array),
  `provider`, and `release` (null or a structured
  `[major, minor, patch, [prerelease]]` value).
- `fact`, with exactly the fields for the issuer's enrolled role.

| Role | Required fact fields |
| --- | --- |
| `qualification` | `qualified` (true), `evidence_ref` |
| `entitlement` | `account_entitled` (true), `model_available` (true), `evidence_ref` |
| `pricing` | `billing_basis`, `hold_amount` (bounded positive decimal string), `evidence_ref`, `offer` |

`evidence_ref` is a `sha256:`-prefixed digest referring to the upstream
issuer's retained qualification, account observation or price quote. The
qualification issuer must have established the current exact deployment,
model and harness qualification. Generic deployment qualification alone cannot
supply model-family, account or quote facts. The account issuer must have
verified availability and entitlement in the enrolled principal's account.
The pricing issuer must have established the exact conservative reservation
amount on the stated billing basis. If the quote uses a time-limited offer,
`offer` is the closed object with `kind: unit_cost_reduction`, integer
`reduction_percent` (1–100), `provenance` (SHA-256 reference), exact matching
`billing_basis`, `observed_at`, and `expires_at`. An ordinary quote has
`offer: null`. A reduction percentage supplies context for an already
established quote. The producer preserves the signed hold amount verbatim and
does not calculate a discount or infer a price.

For each enrolled grant the attestor requires exactly one valid positive fact
from each role. Missing, duplicated, stale, unqualified, conflicting or
incorrectly signed facts omit that grant. The three roles must attest the same
exact route object. The producer validates the reviewed private bundle and its
generation, normal recipe authorization and exact installed model and harness.
The snapshot references are digests of the three exact signed fact envelopes.
The producer emits candidates sorted by grant, a complete empty snapshot if
none qualify, and an expiry no later than the earliest candidate fact, issuer,
offer or snapshot lifetime. Keys, raw upstream evidence, task content and
account or lease secrets are absent from this payload. The enrolled receiver
must still authenticate the live occurrence or run and apply its own current
qualification, grant, inhibition and execution fences before accepting it.

The independent CLI takes five explicit paths:

```sh
sovite-route-evidence-attestor \
  --enrollment /owner/enrollment.json \
  --private-key /owner/private/attestor.pem \
  --bundle /owner/reviewed-bundle.yaml \
  --request /owner/request.json \
  --output /owner/out/snapshot.json
```

The public enrollment document has exactly `schema`
(`sovite.route-attestor-enrollment/v1`), `installation_id`, `attestor`
and `fact_issuers`. The latter entries use the fields of
`RouteEvidenceEnrollment` and `RouteFactIssuer` respectively, with public keys
encoded as Ed25519 PEM strings and grant IDs as JSON arrays. The request has
exactly `schema` (`sovite.route-attestation-request/v1`), `proof_kind`
(`occurrence` or `run`), `proof` (the complete corresponding owner proof
fields), `input_class`, `revision`, `facts`, and `selected_grant_id`. An
occurrence snapshot covers the whole enrollment and uses
`selected_grant_id: null`. A run snapshot is restricted to the exact admitted
grant supplied by the owner. The receiving store validates that grant against
the running Job. The private key file must be a regular owner-only file and
the output path must be new. A nonzero exit means no snapshot should be
published. The CLI has no network operations or publication side effects.

Keep must obtain the authenticated owner proof through its owner integration,
allocate revisions against the durable store, retain the signed upstream
facts under its evidence retention policy, and submit the generated
snapshot through the existing owner publication seam. CLI input files must
remain in that independent owner boundary. This source implementation does
not enroll provider accounts or install upstream signers, and the static
fact collection fixture does not establish any live provider or offer
availability.

## OpenCode catalog and account dependency

`OpenCodeEntitlementCollector` fills the attestor's entitlement role in a
separate owner process. It accepts a reviewed private bundle and authenticated
owner scope with a closed, independently authorized account evidence input.
Only native OpenCode Go recipes with the exact installed model, harness,
capabilities, provider selector and explicit harness version are considered.
The collector does not infer a provider model, a model family, release class,
billing offer, price, remaining quota or execution qualification.

The enrolled operator chooses exactly one catalog source:

- `opencode-models` runs the explicitly reviewed, SHA-256-pinned, read-only
  executable at its exact expected version. The collector accepts the measured
  `opencode v<version>` protocol and runs only
  `opencode --standalone --log-level none models`. The process has a new
  temporary working directory and home, no inherited environment credentials,
  no user or project configuration, and no injected provider or model
  configuration. Both subprocess stages share a bounded timeout. Output is
  bounded to a closed list of exact provider/model identifiers. Malformed
  output, a version or executable mismatch, interruption or a failed process
  refuses the collection. Unlisted selectors yield no entitlement fact.
- `reviewed-catalog` accepts a separately enrolled catalog authority's signed
  positive evidence for the exact selector, route, account and harness version.
  This source is explicitly selected at installation. It is suitable when the
  provider-owned catalog must be reviewed independently of the standalone
  CLI inventory. This evidence is an owner assertion referencing the retained
  catalog observation. The collector makes no claim to have contacted the
  provider or executed its CLI in this mode.

The model inventory is not an entitlement test. In particular, the native
OpenCode Go adapter configures its selected model explicitly. Listing a
self-declared model through that configuration cannot establish provider
availability. The independent account issuer must positively establish both
account entitlement and model availability under its enrolled account.
The qualification and pricing issuers remain separate from this collector.

### Closed source receipts

A source issuer has an explicitly installed Ed25519 public key, unique issuer
ID, role (`account` or `catalog`), principal, workspace, repository, grant IDs,
`account_ref` (SHA-256 digest referring to the enrolled account), key-validity
interval and bounded `max_ttl_seconds`. The collector's entitlement signing
authority is a distinct installed `RouteFactIssuer` with role
`entitlement`. Its private key, the account key and a reviewed catalog key
must be distinct.

Each source receipt has exactly `payload` and `signature`, signed over
`sovite.db.canonical(payload)` using Ed25519 with a standard base64 signature.
The payload fields are `schema` (`sovite.opencode-catalog-source/v1`),
`installation_id`, `issuer_id`, `role`, `account_ref`, `scope_digest`,
`generation`, `observed_at`, `expires_at`, `route` (the same exact route
object used by the attestor's fact contract), and `fact`.

| Source role | Exact fact fields |
| --- | --- |
| `account` | `account_entitled` (true), `model_available` (true), `selector`, `evidence_ref` |
| `catalog` | `catalog_present` (true), `selector`, `harness_version`, `evidence_ref` |

The `selector` is the exact native adapter selector
`opencode-go/<provider_model>`. The `evidence_ref` is a SHA-256 reference to
the issuer's retained account or independently reviewed catalog evidence.
Signatures, account and owner scope, generation, expiry, exact route agreement
and reviewed bundle authorization must all be current. Missing, negative,
duplicated, conflicting or stale evidence produces no fact for that grant.
No catalog source is an automatic fallback for another.

### Collection interface

```sh
sovite-opencode-catalog \
  --enrollment /owner/catalog-enrollment.json \
  --private-key /owner/private/entitlement.pem \
  --bundle /owner/reviewed-bundle.yaml \
  --request /owner/catalog-request.json \
  --output /owner/out/catalog-collection.json
```

The enrollment contains exactly `schema`
(`sovite.opencode-catalog-enrollment/v1`), `installation_id`, `fact_issuer`,
`account_issuer` and `catalog`. The issuer objects have the explicit
`RouteFactIssuer` or `CatalogSourceEnrollment` fields, with PEM public key
strings and grant ID arrays. The catalog object is strictly one of:

- `{"kind":"opencode-models","installation":{...}}`, with
  `executable` (absolute, read-only executable path), `executable_sha256`,
  `version`, `timeout_seconds` and `max_age_seconds`.
- `{"kind":"reviewed-catalog","issuer":{...}}`, with the complete second
  `CatalogSourceEnrollment` for the same account.

The request contains exactly `schema` (`sovite.opencode-catalog-request/v1`),
`proof_kind`, `proof` (complete occurrence or run fields), `input_class`,
`receipts` (the signed source envelopes), and `selected_grant_id` (null for
an occurrence and exact admitted grant for a run). A reviewed-catalog
enrollment requires both source receipts. A command enrollment requires the
account receipt and refuses an unexpected reviewed-catalog receipt.

The output is a new owner-only `sovite.opencode-catalog-collection/v1` JSON
file identifying the selected mode and collection state, a list of compatible
signed `sovite.route-fact/v1` entitlement facts, their retained evidence objects
and the bounded model inventory observation for the command mode if it ran.
Each fact's expiry is clipped to the current account, catalog and issuer
lifetimes. Its `evidence_ref` hashes the corresponding evidence object in this
output, which records the exact source receipt and observation digests.
Retain the output and signed source inputs in the independent owner's
evidence store. Pass only the signed `facts` alongside independently verified
qualification and pricing facts to the existing route evidence attestor.
The receiving owner still authenticates the live occurrence and enforces
the ordinary route and budget admission.

The Linux command adapter uses a private subprocess group and separate temporary
configuration. Commission it with an independently installed immutable binary
and a metadata-only owner environment with loopback access for its standalone
server. Do not mount real agent workspaces, account credentials or other
owner secrets into that subprocess. The input/output owner boundary and
actual catalog/account issuer enrollment remain deployment requirements.
The reviewed source may be used for newer catalog models once an independently
authorized catalog issuer has gathered and signed the actual positive evidence.
There is no Claude or Codex model API collector in this increment.

## Typed private review packet admission

An enrolled `operator_recipes` definition may add `owner_dispatch_policy`, the exact name of the installed private route policy. This is available only for the existing typed `review_packet` recipe with its one fixed no-tools private grant. The collector continues to call `POST /api/operator-recipes/{recipe_id}/review-packets` using the existing authenticated named caller body. It supplies no Work identifier, proof, lease, fence, budget or route preference. Ordinary operator and caller tasks cannot use this dedicated grant. An installation without the explicitly composed review owner refuses every new such occurrence before any budget effect. Existing review recipes without the field keep their fixed-grant behavior.

Compose `DispatchCoordinator` with `review_only=True` and its actual owner proof resolver, route evidence store, commitment budget and scoped worker. Create `ReviewDispatchOwner(coordinator, ReviewDispatchEnrollment(recipe_id, caller, workspace_id, repository_id))` and pass it as `review_dispatch_owner` to the existing `create_app` factory. The proof resolver must additionally implement `resolve_review_occurrence(request: ReviewOwnerRequest)` to locate the server-side, independently enrolled Work occurrence. The closed request includes the exact recipe ID, caller, workspace and repository, logical occurrence digest, source generation, canonical task digest and class. Only an exact authenticated `OwnerOccurrenceProof` with the same scope and non-operator principal can proceed. The original owner resolver independently rechecks it through ordinary `resolve_occurrence` and `resolve` before budget and dispatch operations. No field in the collector's request can create the proof or its Work enrollment.

A routed review preserves the existing packet grammar, recipe provenance, freshness, source and caller checks, pause and due slot. The coordinator accepts only the recipe's exact enrolled grant through the saved preference; a different grant cannot become a fallback for this fixed typed packet. Its reservation journal is keyed to the same exact recipe/caller occurrence, independent of which Work item the issuer claims. A changed Work lineage or request cannot create another reservation. The normal Job admission transaction binds both the exact review occurrence provenance and the reserved dispatch journal. It preserves the existing recipe receipt idempotency domain so a confirmed repeat can recover the same receipt without a new Work lease or reserve. The authenticated result projection remains reference only. Ordinary workers exclude the dispatched Job, and the dedicated review dispatcher refuses other Jobs. A response timeout leaves the same pending or held reserve identity for reconciliation.

The API factory is an explicit private composition seam. The ordinary startup path has no review proof issuer, route evidence or budget context. A Work owner enrollment must map the exact server-generated occurrence/task digest to a current authorized Work item, run, invocation, attempt, lease ID/generation and owner scope. Use the actual served `work.run.resolve-v2`, `work.run.invocation-receipt-get-v1` and `work.lease.read-v1` operations from the enrolled owner credential to verify those facts. The correlated run registration must be issued by its verified gateway identity. The direct caller cannot obtain correlation by supplying invocation/attempt JSON. Neither current Work owner reads nor the Sovite API creates this occurrence mapping automatically. The deployment must separately establish enrollment/claim authority, the exact scoped shared budget and attestor, the dedicated lease service/worker and the operator-peer host-root witness before opening a C3 collector. No production deployment is enabled by the composition seam.

### Durable enrollment intent

The installed private review owner records a `sovite.review-enrollment-intent/v1`
only after checking the exact typed packet, active generation, enrolled target,
current grant qualification, pause state, source provenance and due slot under
the existing database authority lock. The logical occurrence is the hash of the
recipe ID and revision, target ID and enrollment revision, trigger and trigger
identity. The intent binds that identity to the complete canonical task and
packet digests. A different packet, task or generation for the same occurrence
is refused with `review_enrollment_conflict` even before any reservation or Job
exists. Concurrent exact submissions record one immutable intent and one audit
append. The ordinary collector endpoint continues to return the same receipt-only
projection on successful admission and a 503 when current owner proof is absent.

The local control owner can export bounded metadata for the independent issuer.

```sh
sovite review-enrollment-intents --limit 100
sovite review-enrollment-intents --occurrence-id <64-hex-occurrence-id>
```

This command requires the installed private runtime configuration and local
owner access. It observes the existing database without initializing or
mutating it. There is no new HTTP route or collector-issued authority. Supply
the result to the independent owner through a protected owner-to-owner channel;
the issuer does not need the platform database credentials. The closed
`sovite.review-enrollment-observation/v1` result contains `observed_at`, `items`
and `next`. Each item contains `intent`, `intent_digest` and `state`. The intent
contains the exact `ReviewOwnerRequest` fields plus grant/policy IDs, recipe and
target enrollment revisions, trigger kind, UTC daily slot where applicable,
source base/head, packet/occurrence digests, expiry, dispatch record key and Job
idempotency key. A packet digest uses the `sha256:` prefix; the owner digest
fields (`occurrence_id`, `task_digest`, `occurrence_digest`, `intent_digest`,
`job_key`) are canonical unprefixed SHA-256 hex. No raw packet, task instructions,
credential or Work proof is in this handoff. Continue scans with `--after <next>`
until `next` is null; scans advance across at most the requested 1–256 rows and
return only the installed scope.

`pending` is an observation that current local admission conditions still hold
and no local dispatch journal or Job has appeared. An external Work operation
could already have committed, and the issuer must reconcile its own immutable
operation journal before acting. `dispatch_held` indicates a local dispatch
journal or an inconsistent Job binding, requiring existing dispatch recovery.
`admitted` identifies an exact existing Job. `paused`, `expired`, `superseded`
and `unavailable` withdraw new enrollment eligibility. Observations do not
claim a lease or issue any authorization. The independently enrolled issuer
must recheck the same intent and its current authority before its own actions.

The issuer needs its own fixed workspace/repository and Work sprint/track
configuration. Derive stable per-operation idempotency keys from the exact
intent digest and persist the owner receipts. Create/adopt the item through
`work.item.create-v1`, register through the gateway's correlated `register_run`
path (`work.run.register-correlated-v1`), then claim with
`work.lease.acquire-v1` using the returned item/run. The gateway issues the
correlated invocation/attempt; the owner supplies the exact current lease ID
and generation. Reject legacy-unbound, changed or uncertain receipt lineage;
never create a new logical operation to resolve an ambiguous commit. The
separate issuer maintains or retires the Work lease and reconciles completion
with the actual Work owner. Establish the budget enrollment against those
records and the independently issued exact AS resource/client/grant/principal
binding. The Vuoro service's owner enrollment file and Cloud gateway's exact
scope commissioning gate require owner-authorized updates. The independent
qualification, entitlement and pricing issuers supply current signed facts to
the route attestor. Only the resulting authorized occurrence, current scoped
resource credential and signed route snapshot may enter the existing runtime
projection. No source-only intent substitutes for any of these proofs.

A fully reviewed static runtime document can start with `occurrences: []`.
The same explicit owner can capture validated intents while the scoped worker
has zero enrolled execution candidates. A projected new occurrence is read
atomically using the existing runtime loader. The collector must retry its
original journaled bytes within the original packet freshness and daily slot.
An expired or changed intent needs owner review, and a confirmed historical
Job receipt remains replayable. Each new schedule slot or PR event gets a new
logical occurrence, with PR events bound to an independently reviewed frozen
source package. The issuer, credential issuance, exact gateway scope updates,
route fact production and bounded collector retry remain separate deployment
dependencies.

### Work occurrence proof verification

A reviewed `WorkProofEnrollment` binds one logical recipe occurrence to the
exact local caller, workspace/repository, task digest, configuration generation,
remote Work principal and client/grant, correlated run/invocation/attempt receipt,
work item and current lease generation. The enrolled fence is derived from these
exact Work lease fields. The enrollment is supplied by the trusted owner
composition. `VuoroWorkProofResolver` verifies current Work owner facts before
issuing the same typed occurrence proof, and verifies the exact admitted local
Job occurrence journal, current owner authorization and execution fence before
and after each remote read of the run proof.

The reader must return the actual owner run, immutable invocation receipt and
current Work lease. A superseded run, stale or ended lease, changed identity,
foreign receipt, altered task, duplicate remote attempt enrollment or missing
owner response refuses proof. Current budget and provider authorization remain
mandatory at their respective effect boundaries.

`ScopedWorkAuthorityReader` is the client for the narrowly commissioned
budget-scope Work proof endpoint. It uses the installed exact OAuth resource,
issuer key, TLS CA, owner scope and catalog revision, and verifies response
scope, original request digest, nonce, and at most five-second owner proof
lifetime. It accepts no endpoint other than the fixed work-proof subresource.
The separately released owner and Cloud gateway must implement and enable that
exact endpoint; the existing generic PAT or runner invocation routes do not
supply the correlated owner authority. The optional direct Work reader is
suitable only for an owner path that preserves the full verified correlation
and grants the necessary read authority. Neither reader creates Work items,
runs, claims, credentials or enrollments. Scheduled production admission still
requires the trusted owner to create and renew those records under its approved
scope. The ordinary default composition has no proof resolver installed.

### Independent Work issuer actuator

The optional `sovite-review-issuer` CLI is a separate owner process. It uses
one occurrence at a time and implements the exact four `tools/call` contracts
from the reviewed Vuoro service 0.1.120 source (`a85c2de7`), with Sprintctl 0.35.0
Work leases and the restricted Cloud issuer scope. It requires the separately
installed Cloud `review-issuer-scope/v1` grant binding and journal admission.
It neither obtains OAuth credentials nor authorizes a budget reservation or
Sovite dispatch. Its inputs contain reviewed metadata and no review packet,
model prompt or provider credential.

The independently provisioned `sovite.review-issuer-config/v1` JSON file has
these exact top-level fields:

| Fields | Authority |
| --- | --- |
| `schema`, `environment_id`, `resource`, `oauth_issuer`, `client_id`, `owner_id`, `workspace_id`, `repo_id`, `grant_id`, `principal_epoch` | Exact installed OAuth identity and current dedicated owner grant. `client_id` is `sovite-budget-commissioning`, `resource` is the canonical HTTPS `/mcp` resource. |
| `scope_binding_sha256` | Canonical SHA-256 of the current immutable Cloud issuer scope, excluding only `approved_calls`. |
| `access_token_key_id`, `access_token_key_sha256`, `ca_sha256` | Issuer AS Ed25519 key ID, exact PEM key bytes SHA-256 and exact CA PEM SHA-256. The TLS context trusts that CA and verifies the resource hostname. |
| `local_review` | Closed object with `recipe_id`, `caller`, `grant_id`, `policy_id`, `target_id`, `input_class` matching the private Sovite owner intent. The local execution grant is distinct from the OAuth grant. |
| `sprint_id`, `track_name`, `priority`, `require_review` | Reviewed Work sprint, track and acceptance policy. |
| `run_manifest` | Exact object with `harness_id`, `harness_build`, `model_id`, `recipe_id`, `observed_profile` (`instruction_digest` and ordered `skill_digests` containing `skill_id`/`digest` pairs). Review the declaration for the actual issuer run. No model selection or provider call is inferred from this manifest. |
| `observation_max_age_seconds`, `max_lease_ttl_seconds` | Reviewed observation age (1–60 seconds) and bound on actual owner-advertised lease TTL (30–3600 seconds). |
| `scope_owner_uid`, `observation_owner_uid` | Trusted independent Unix owners of the transferred files. Neither may be the actuator UID. |

Use a dedicated unprivileged process UID. A root-owned, non-peer-writable
configuration and pinned trust files, an owner-only journal directory and
access-token file, and the separately owner-written scope and observation files
are required. Use absolute paths to actual files, not symlinks. The observation
must be the exact current `sovite review-enrollment-intents --occurrence-id`
result for a single occurrence, with `state: pending`, original digest and
expiry. Arrange fresh owner-to-owner delivery; an old observation is refused.
The current scope must be the current separately authorized owner scope, with
unchanged immutable grant binding. Input transfer and custody remain existing
owner provisioning responsibilities.

An operator or separately authorized owner process can run the same command
with `plan`, `step` and `reconcile` in turn, passing these paths:

```sh
sovite-review-issuer plan \
  --config /etc/sovite-issuer/config.json \
  --observation /var/lib/sovite-issuer-input/observation.json \
  --scope /var/lib/sovite-issuer-input/cloud-scope.json \
  --journal-root /var/lib/sovite-issuer/journal \
  --access-token /var/lib/sovite-issuer/access-token \
  --access-token-key /etc/sovite-issuer/as-public.pem \
  --ca /etc/sovite-issuer/gateway-ca.pem \
  --occurrence-id <64-hex-occurrence-id>
```

`plan` returns the exact reviewed MCP parameters and their canonical SHA-256,
with the proposed short-lived `approval` row. Compare those parameters and copy
only the reviewed approval into the independently managed Cloud owner's scope
file. That owner's scope publication and current OAuth grant are separate from
this CLI. No approval is written by `plan`. A `step` requires the same fresh
owner observation and current scope approval and performs at most one call.
The full exact issuer JWT is checked against the pinned AS key, resource,
issuer, owner/client/workspace/grant/principal epoch and three exact issuer
scopes. The HTTP client has a 12-second absolute network deadline and bounded response bytes, no redirects and
no environment proxy or credential fallback. The Cloud gateway independently
rechecks its current stored grant and exact call approval.

Each step is bound to the same immutable intent/config digest and one stable
idempotency key. A private fsynced journal records the pending call before
transmission and the authenticated response before a subsequent step can be
planned. Independent owner observation and scope are reopened after pending is
persisted, immediately before transmission. The fixed sequence is `create_task`
with digest-only title/description, journal-correlated `register_run` (legacy
unbound run responses are refused), then `claim_work` for that exact item/run.
Any mismatched, missing or uncertain response leaves the pending slot in place.
`step` cannot continue while uncertainty exists. `reconcile` requires current
approval for the exact same pending operation and reuses the same key and
parameters. Cloud may refuse a run retry while its invocation journal still
requires independent owner readback. `plan` reports the latest bounded refusal
category, including `gateway_resolution_required`; it never includes raw gateway
error text. Retain the pending journal, reconcile at
that owner and retry only the same operation. A different key would violate the
owner contract. The dedicated claim assertion has only `work:claim`, so the
0.1.120 edge's exact optional reclaim-observation warning is accepted without
requesting read or evidence authority. A takeover, foreign lease or unexpected
warning cannot produce an enrollment receipt.

On an observed active claim, the journal retains the exact task, bound run
invocation receipt and lease ID/generation. The locked Sprintctl 0.35 basis
must name the fresh full item release revision (`description:v0`, exact SHA-256
of the digest-only task description, `revise:0`). A reviewed task requires its
exact `create_task` review release digest, recomputed from that revision and
aggregate UUID, the newly frozen browser-outcome contract and empty context
refs, together with the human-authorized verification contract. An unreviewed task requires the owner's null release digest and default
checked verification contract. These two shapes were observed with the released
Sprintctl 0.35.0 and Vuoro service 0.1.120 in a disposable PostgreSQL 17.12 owner
fixture. A changed basis or verification contract remains held pending owner
reconciliation. Every subsequent heartbeat retains the same locked basis. The receipt is expressly a last
authenticated Work owner observation requiring independent current Work proof
readback. `plan` reports the owner-advertised heartbeat due time. While the
original intent remains pending and current, an explicitly approved `step`
may heartbeat exactly that same lease/run with the prescribed no-key heartbeat
contract. The CLI has no background renewal, refuses changed/expired leases
and stops when the original intent is admitted, paused, held, superseded or
expired. The Work owner chooses lease TTL. A last owner lease can outlive the
intent until it expires or the independently authorized Work owner retires it.
The actuator cannot end leases, report outcomes, recreate lost owner lineage,
retire the grant or mint replacement authority. Retain its private journal for
owner-led reconciliation and expiry/retirement. Existing budget enrollment,
current Work proof and budget receipt readback, route evidence, scoped worker
credentials and runtime projection are still independently required before
Sovite dispatch. No synthetic source test qualifies these live steps.
