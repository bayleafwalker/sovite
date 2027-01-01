# Console API contract

Operator endpoints require authorization via `Authorization: Bearer …` or the HttpOnly `sovite_session` cookie. Workflow definition/binding endpoints use author authority; workflow job and approved-output endpoints have the scoped authorities described below. Cookie mutations require an exact `Origin` matching `SOVITE_PUBLIC_ORIGIN`. Requests and responses are JSON. The static console and API use the same origin. No operator credential is stored in browser localStorage. Errors use `{detail:{code,message}}`; messages never contain model or tool output.

Hosted installations only (a `SOVITE_HOSTING_ENVELOPE` is configured on the service) expose the author/activator bundle routes. They are not operator routes, and the operator token is refused on both. `sovite compile` and `sovite activate` are clients of these routes: they use `SOVITE_CONTROL_URL` plus `SOVITE_AUTHOR_TOKEN` or `SOVITE_ACTIVATOR_TOKEN`, need no database credential, and are the only hosted CLI paths for compilation and activation.

- `POST /api/bundles` body `{bundle:object}` requires the author role and returns 201 `{status:"compiled",generation:string}`. It stores a draft revision and does not change the active generation. A bundle that exceeds the current policy or hosting envelope returns 422.
- `POST /api/bundles/{generation}/activate` takes no body, requires the activator role and returns 200 `{status:"activated",generation:string}` for the requested generation. It is the initialization route: once a generation is active, a request for a different one returns 428 `precondition_required` and the next route must be used. Misuse returns 401/403/404/409/422. There is no hosted `reload`.
- `POST /api/bundles/{generation}/activate-if-current/{expected_current}` takes no body and requires the same activator role. It returns the normal activation response only if the expected generation is still active under the authority lock; otherwise 409 `configuration_changed`. The separate route prevents older servers from ignoring a precondition. A change that only reorders resources returns 409 `reorder_only` unless the query contains `allow_reorder_only=true`. CLI: `sovite activate GENERATION --expected-current BASELINE_GENERATION [--allow-reorder-only]`. This is compare-and-set only: it does not check or record that anyone reviewed the change, and it is not a live permission or work-state check.
- A refused activation on either route changes nothing and is recorded as `configuration.activation_refused` in `GET /api/audit`: the actor's role, the requested generation, and `{reason,expected_current,observed_current}`. Text that is not a generation is recorded as `invalid`. Requests refused for a missing or wrong role are not recorded.

- `POST /api/auth/session` body `{token:string}` creates a cookie and returns `{identity:"operator",role:"operator"}`. `GET /api/auth/session` returns the authenticated identity. `DELETE /api/auth/session` signs out.
- `GET /api/overview` returns generation, component/job counts, worker observations, qualification state, audit verification, storage/security settings and capabilities. A catalog entry is not evidence of live model readiness.
- `GET /api/catalog` returns arrays of declared models, harnesses, agents, tools, compute, destinations, data classes and profiles plus generation.
- `GET /api/grants` returns declared grants with inhibit and qualification state. `POST /api/grants/{id}/inhibit` and `POST /api/grants/{id}/resume` accept `{reason:string}`. An inhibit blocks dispatch/release and requests cancellation; resume cannot override disabled configuration or missing qualification.
- `POST /api/route-policy/preview` accepts `{policy:{schema_version:"sovite.route-policy/v1",routes:[...],observations:[...]},input_class?,expected_generation?}` and requires operator authentication. It evaluates ordered route entries against exact active grant recipes under the authority snapshot lock and returns `generation`, `input_class`, `evaluated_at`, ordered `candidates`, `exclusions`, and `zero_candidates`. Omitted input class selects the highest installed class. An explicit class is checked by the same admission policy as a job. Unknown class returns 422; a superseded expected generation returns 409. It never dispatches work. Each candidate includes `grant_id`, `expected_generation`, `input_class`, `model_id`, exact configured `provider_model`, `model_adapter`, `harness_id`, `harness_kind` and declared `native_harness_kind` (null when absent), and exact `model_boundary`. Normal job admission rechecks authority.
- `GET /api/jobs?limit=100` returns jobs. `POST /api/jobs` accepts `{grant_id,task,idempotency_key?,input_class?}`. Operator submission uses deliberate operator authority while retaining class, workflow-only, qualification and inhibit checks.
- `GET /api/jobs/{id}` includes the task and resolved recipe. `POST /api/jobs/{id}/cancel` requests cancellation. `GET /api/jobs/{id}/artifact` is the operator artifact path; show sensitive content only after deliberate interaction.
- Job states are `queued,running,retry_wait,completed,failed,cancelled,blocked`. A retained artifact does not by itself establish current content-release authority. Error codes are bounded values, never provider exception text.
- `GET /api/receipts` is operator-only. Caller projections do not reveal private job IDs, artifact-store URLs, provider task IDs or provider errors.
- `GET /api/audit?limit=200` returns bounded metadata and chain verification. Task, model and tool bodies are excluded.
- `GET /api/qualifications` returns signed evidence, current validity and `effective_expires_at` (the earliest record/evidence/issuer deadline for a valid record, or `null` when no absolute deadline exists or the record is invalid). Use `valid` independently: `null` alone grants no authority. V3 commissioning records sign `expires_at: 0` as a schema-specific storage sentinel; it is not an execution deadline. Creation occurs through CLI, not the console. See [change-bound commissioning](SECURITY.md#change-bound-commissioning-opt-in).
- `GET /api/deployments` reports desired bundle revisions, not proof of completed Kubernetes reconciliation.
- `GET /health/live` returns `{"status":"ok"}`. `GET /health/ready` checks the database and artifact backend, not model competence.

## Caller MCP and result release

`POST /mcp` is an authenticated JSON-RPC endpoint for configured caller tokens; operator tokens are rejected. Allowed methods are `initialize`, `notifications/initialized`, `ping`, `tools/list` and `tools/call`. This transport uses bounded request/response JSON without server-side SSE streams.

| Tool | Input | Result authority |
| --- | --- | --- |
| `list_candidates` | `{input_class?}` | Lists caller-visible grants; details require installed discovery-class clearance. No reservation or live-account/capacity probe. |
| `begin_task` | `{grant_id,task,idempotency_key,input_class?,expected_generation?,previous_attempt?,selection_reason?}` | Admits under current authority and returns the installed projection. Lineage is metadata only; the rationale is private job data. |
| `task_status` | `{receipt}` | Rechecks ownership and current authority; returns the producing job's authorized projection. |
| `read_result` | `{receipt}` | Releases content only to an exact configured scoped reader. A producing caller uses task_status for class-aware content unless also listed in result_readers. |

A `reference` grant preserves the original two-field `{receipt,status}` projection and the fixed pending/available/unavailable status vocabulary. A `class-aware` grant may include content only when `output_class` fits the current caller clearance. A receipt alone is never a bearer read credential.

An exact identity in `result_readers` can read the producing job's artifact without operator-wide access. Reader membership is required in both the pinned and current grant, and the identity must remain configured. This is scoped content authority, not permission to submit the producer's work. Current producer authority, generation, qualification and inhibits are checked on release. Artifact digest and job storage identity are verified, with authority checked again after storage I/O. An absent legacy output declaration resolves to the highest installed class. Failure never releases content; provider errors and artifact bodies are excluded from audit metadata.

Detailed discovery uses optional installed `discovery_class`, defaulting to the highest installed class without mutating existing bundle hashes. Each candidate's `caller_clearance` must meet it. Below clearance only `grant_id`, `return_contract` and `details: clearance_required` are returned; generation and observation details are withheld. A detailed response separates declared route/capability/class/return facts from current grant-policy/installation-qualification observations. Workflow-only routes say `bound_workflow_required`. Capacity, gateway runtime availability, live accounts, quality and prices are not probed. Every admission and later owner boundary still rechecks the actual request.

Route preview policy v1 orders explicit `grant_ids` or selectors over exact installed model/harness IDs, can require installed harness capabilities, select a structured model adapter, and request `specific` or `latest_qualified` selection. The optional `harness_kind`, `native_harness_kind`, and `model_boundary` fields constrain the actual installed harness type, resolved native harness across direct and remote instances, and the declared model destination boundary (`private` or `public`). The same checks are applied before owner evidence resolution in occurrence admission and before provider dispatch of a running Job. The browser can add the preferred provider order or set a reviewed family/class for latest qualified selection without fixing installation-specific grant and harness IDs. Unknown explicit grant IDs appear as exclusions. Model family/class selectors need matching structured operator-supplied observation fields. Time-bounded route priority overrides apply only while `starts_at <= evaluated_at < ends_at`. An optional route `required_billing_basis` matches the observation's exact, explicit billing-basis label. A missing or `unknown` billing basis excludes that candidate when such a constraint is present, and a different label produces a billing-basis mismatch.

Each observation names one grant, its exact installed model/harness IDs, active `generation`, bounded `provenance`, `observed_at` and `expires_at`, `availability` (`available`, `unavailable`, `unknown`), `entitlement` (`entitled`, `not_entitled`, `unknown`), and a `billing_basis` label (`unknown` when unavailable). The optional structured `model_fitness` object contains `state` (`qualified`, `unqualified`, `unknown`) and a provenance string. It records an operator claim about model fitness, with the enclosing observation's identity and validity interval. `latest_qualified` requires a fresh `qualified` claim and `release` with numeric `major`, `minor`, `patch` and optional structured prerelease parts. Missing qualification or release information and adverse observations have explicit exclusion reasons. A `specific` selector may still preview an authorized binding with unknown model fitness, availability, entitlement or billing when no constraint requires that fact. Stable releases sort above prereleases at the same numeric version, with numeric identifiers before text and deterministic grant-id ties.

All observations are explicitly labeled `operator_supplied` in candidate projections. A candidate has `owner_admission: permitted_at_observation` and `installation_qualification: required_and_satisfied` or `not_required`, reflecting the owner admission at the locked snapshot. Current owner authorization includes any required installed qualification, workflow binding and grant/inhibit/class checks. Operator claims neither attest those checks nor establish provider, account or execution readiness. The response reports `provider_readiness: not_probed`. Generation/identity mismatch, future/expired observations, unavailable or not-entitled facts exclude the candidate. Missing facts remain unknown; preview makes no endpoint calls. Observations and route ids must be unique, identifier lists cannot repeat entries, there are at most 64 routes, 512 observations and 512 identifiers per list, with 4,096 total matched bindings per evaluation. Text metadata is bounded to 512 printable trimmed characters. Timestamps are finite epoch seconds bounded through year 9999, priority values are integers between -1,000,000 and 1,000,000, and release numeric components are nonnegative integers bounded to 2³¹-1 with at most 16 prerelease identifiers of up to 64 characters. Malformed input returns 422, including duplicate JSON keys, invalid identity or observation states, and excessive metadata.

`selection_reason` is optional nonempty UTF-8 text of at most 500 characters, retained only in private operator-visible `resolved.selection`, under the job's class/placement. It is absent from model input, caller status, discovery and audit details; missing rationale is explicitly `not_supplied`. `previous_attempt` is an owned receipt, at most 256 characters, recorded separately from an approved transfer. It reads no artifact and grants no content access.

An exact same-role idempotent replay recovers its existing receipt before re-admission; release still rechecks current authority. A changed binding, rationale or lineage under that caller-scoped key returns `idempotency_conflict` with the owned receipt. MCP reports `previous_attempt_unfinished` and `previous_effect_uncertain` distinctly, without private output. Unknown and foreign receipts share a generic refusal. See [the discovery and retry contract](CALLER-DISCOVERY.md).

The operator console **Routes** view edits a JSON draft in memory, orders installed grants, accepts optional observation and priority-window input, and previews against the current generation. It can load or download the policy JSON. Recipe occurrences continue to use the recipe's fixed grant. For an isolated synthetic browser smoke, run `node tests/browser/route_console_smoke.mjs` with Playwright and a Chromium runtime available; `PLAYWRIGHT_MODULE`, `SOVITE_CHROMIUM` and `SOVITE_PYTHON` select local installations.

### Saved route preferences

Named route preferences in private installations use the existing owner metadata and audit transaction. They carry the preference schema and ordered routes only. Live availability, entitlement, model-fitness, release and billing observations are supplied separately at evaluation. Existing platform bundle revisions, grant authority, execution leases and active task bindings stay independent of these preferences.

| Endpoint | Contract |
| --- | --- |
| `GET /api/route-policies?limit=100&after=NAME` | Current revision summaries in policy-name order, with `next_after` for another page. |
| `GET /api/route-policies/{policy_id}` | The current exact revision and preference document. |
| `PUT /api/route-policies/{policy_id}` | `{expected_revision:null\|string,policy:{schema_version:"sovite.route-policy/v1",routes:[...]}}`. An explicit null creates a name; update uses a current base revision. Returns `policy_id`, `revision`, `policy_digest`, `parent_revision`, `revision_number`, policy document, actor/time, `current_revision` and `replayed`. |
| `GET /api/route-policies/{policy_id}/revisions?limit=100&from_revision=REVISION` | Newest-first immutable revision summaries. `next_from_revision` names the first entry on an older page; `current_revision` identifies the head at read time. |
| `GET /api/route-policies/{policy_id}/revisions/{revision}` | Exact historical preference document and `current_revision`. |
| `POST /api/route-policies/{policy_id}/preview` | `{revision,observations:[...],input_class?,expected_generation?}` evaluates that exact saved revision through the existing current route-preview admission. `saved_policy` identifies the name, revision, revision number and policy digest, and labels `current_revision_at_read`. |

The revision identifier hashes the policy name, parent revision and canonical preference content digest (sorted JSON keys, array order retained). It distinguishes new revisions even when a policy returns to earlier contents. The same request against the same base recovers its saved revision after a subsequent edit without moving the head. Changed content against a stale base refuses with 409 `route_policy_revision_conflict`. Creation and updates serialize with the current owner lock. Historical reads recompute both digests. Audit entries retain the revision identity, parent, content digest and revision number under the operator actor. Observation content and policy text are omitted from those audit entries.

All endpoints require current operator access. Cookie-authenticated writes and preview require the configured Origin. Hosted installations refuse these saved-policy operations until their tenant owner contract is defined. Policy names and route fields are bounded, the serialized preference document is capped at 64 KiB, and the saved document excludes observations or arbitrary endpoint, grant or credential configuration. A saved revision is a preference, with no automatic dispatch, provider calls, subscription entitlement or budget enforcement. Historical revision preview still checks the current bundle and grant authority; a supplied `expected_generation` fences a changed bundle. Recipes retain fixed grant admission.

The console provides named Save preferences, Load current, revision history, Preview saved revision and Download preferences. Load replaces routes and retains parsed, in-tab observations. Save stores parsed schema and routes only. Preview routes checks the raw JSON draft; Preview saved revision evaluates the matching saved preference revision with separate draft observations. The Download JSON action exports the entire temporary draft. Preview results identify saved revision and policy digest where applicable, alongside the current platform generation and the actual priority at evaluation.


## Data class and workflow admission

An omitted job or workflow `input_class` selects the highest-ranked installed class. An explicit class must exist and fit the selected grant and every receiving destination. Inputs at or above v1alpha2's `restricted_class`, or the highest installed class in v1alpha1, require private-boundary inference. `destinations[].boundary` is private or public; omission derives private from local/private kinds and public from cloud. Native subscription providers and OpenCode Go must use a public cloud destination. Changing a model does not declassify its input.

| Endpoint | Body | Authority and effect |
| --- | --- | --- |
| `POST /api/workflows/validate` | `{workflow}` | An author, or an operator in a self-hosted installation without a hosting envelope, validates structure. It creates no runtime authority. |
| `POST /api/workflows/bind` | `{workflow,requirements_ref,session_policy_ref,expected_generation,input_class?}` | The same author boundary selects and durably records a binding after checking every role grant, destination and transfer. |
| `POST /api/workflows/jobs` | `{binding,role,task?,idempotency_key,source_release?,transfer_id?,previous_attempt?,selection_reason?}` | A caller or operator submits a delivery role from an author-recorded current binding. Caller role-grant authority still applies. |

Bindings carry pinned requirements/session-policy references, workflow revision, installation identity, bundle generation, role selections, input classes and transfer policy. A valid hash or local compilation is not an admission credential: the exact binding must have been recorded through the author boundary. External authoring roles cannot be submitted as delivery jobs. Grants marked `workflow_only: true` reject ordinary MCP and direct operator submission. Superseded generations and inhibited source/target authority fence existing and new work.

## Approved output and declassification

An installed `output_contracts` entry names the source ceiling, output class, permitted destinations, verification procedure and authorized approvers. Class reduction and private-to-public workflow transfer require explicit output approval. The API records an approver's decision over exact bytes; a model assertion or output class label does not prove the transformation is safe.

- `POST /api/output-releases` accepts `{source_job_id,source_digest,contract_id,expected_contract_revision,expected_generation,content,evidence_refs}`. The source must be a currently authorized completed job. Its stored artifact and supplied digest are checked. The authenticated identity must be listed in the exact installed contract's approvers; non-operators must remain configured caller identities. At least one pinned evidence reference is required.
- Approval stores exact output bytes and returns `{release_id,output_class,output_digest,contract_revision,destinations}`. An identical repeated approval reuses the durable release identity. It grants no authority beyond the listed destinations and cannot revive a superseded source.
- `GET /api/output-releases/{release_id}` is restricted to the contract's approvers and returns verified approved content, class and destinations. This is separate from scoped `read_result` access.
- A role submission naming `source_release` must name the bound `transfer_id` and supply no additional task text. The server verifies source binding/role, contract revision, receiving model destination and input class, then supplies only approved content. A role requiring an output release cannot be started through an ordinary task string.

Approvers perform the configured verification procedure before approval. Digests identify the artifacts considered; pinned evidence records the decision inputs. Neither alone proves the procedure was correctly performed. Source and release authority are checked again when approved content is read or transferred.

## Development coordinator sessions

`GET /api/coordinator-sessions/{receipt}` returns session metadata for the
submitting caller under a current class-aware grant with output clearance.
MCP `task_status` returns the verified session and candidate bundle on success.
See [configuration, record fields and real repository prerequisites](repository-runtime.md#development-coordinator-sessions).
Only development installations and explicitly synthetic repositories qualify.

## External native harness contract

The worker sends the following exact body to the configured agent-http service's `POST /run` endpoint:

```json
{
  "task_id": "durable-job-id",
  "agent_id": "fixed-installed-agent",
  "configuration_revision": "sha256:compiled-generation",
  "input": {"task": "Complete this bounded task."}
}
```

The request uses the configured bearer token and `Idempotency-Key: durable-job-id`. Set `SOVITE_HARNESS_AGENT_ID` and `SOVITE_BUNDLE_PATH` on the fixed service. When the platform uses a hosting envelope, load the same `SOVITE_HOSTING_ENVELOPE`; the service compiles that exact generation and rejects raw-bundle or different-envelope revisions. This does not broaden the narrower service-only hosting profile, which permits internal model-gateway connections only.

## Remote helper enrollment administration

The operator API exposes read-only `GET /api/helpers/readiness`. It reports
current binding state, bounded enrollment/session projections, and whether
current signed qualification evidence contains a host-class record matching the
active binding's role, image and weights digests, destination, trust tier,
retention, and cancellation bound. Malformed, stale, oversized, or misbound
records produce fixed error codes. This endpoint is diagnostic only:
`dispatch_authority` is always false, and qualification records do not prove
live host state or enable dispatch.

The operator API exposes `POST /api/helpers/enrollments/{enrollment_id}` to provision an enrollment, `POST /api/helpers/enrollments/{enrollment_id}/rotate`,
`POST /api/helpers/enrollments/{enrollment_id}/revoke`, and
`POST /api/helpers/reconcile`. Each route requires the existing operator identity;
caller and gateway credentials are not accepted. Provisioning accepts bounded `binding_id`, `installation_id`, `role`, and `certificate_pem` fields and returns only `{enrollment_id,provisioned:true}`. The selected active binding must declare that enrollment role. It records a client certificate that has already been issued by the separately managed helper CA. Rotation accepts a bounded
`certificate_pem` body containing a client certificate that has already been
issued by the separately managed helper CA. The CA and private signing key stay
outside Sovite. Sovite validates client-certificate usage and enrollment key
type, provisions the enrollment or atomically rotates its certificate, and
fences sessions using the prior certificate. Revocation marks the enrollment revoked and fences its active
sessions in the same transaction. Reconciliation returns per-binding helper
demand and fences sessions whose enrollment expired or was revoked, or whose
binding generation/role is no longer current. Mutations and demand reconciliation
append actor-attributed durable audit events in their state transaction.

These routes do not implement CSR issuance or a helper renewal handshake. They
do not return certificate material or echo certificate parsing errors.

## Remote worker execution API

The versioned external worker API exposes `POST /internal/execution/v1/{pull,
start,renew,status,handback,complete,lookup}`. It mounts only when dedicated
`SOVITE_EXECUTION_TOKENS` are configured and the Python 3.12+ generated-contract
runtime is installed. Tokens map configured workload identities to unique
values of at least 24 characters. `compute_id` comes from `SOVITE_COMPUTE_ID`;
neither identity is accepted in request JSON. Execution tokens must be distinct
from operator, caller, author, activator, and inference-authority credentials.

External pull and start use only the admitted `agent-http-v1` profile. Pull
returns a task and a minimal recipe projection with agent id, endpoint,
optional credential environment-variable name, idempotency flag, and timeout.
It does not return the resolved model recipe or any credential value. Tool-agent
and gateway jobs remain available to existing local worker routes and are not
reserved by this external profile. Repeated start never returns a start
capability. Generated request and successful response schemas are loaded from
the installed package's authenticated resources and validated at both owner and
client boundaries.

`renew` and `handback` use the exact execution tuple plus a unique
`operation_id`. `complete` uses that tuple plus `operation_id`, an outcome, an
optional finite error code, and an optional `result_json` string containing one
JSON object. These mutations journal their exact request digest in the existing
owner operation table; same-key retries return the committed result and changed
requests conflict. `status` and `lookup` are read-only, workload-scoped
observations. All requests have a 65,536-byte ceiling, with generated per
operation response bounds and no truncation.

Status reports only the exact fence's state, finite Job status, phase, lease
expiry, and deadline. Lookup returns journal metadata without private request
or response bodies. The API retains the existing owner transaction, audit,
replay, cancellation, recovery, and authorization guards; no second queue or
lease authority is introduced.

## Provider routes under the program ledger

The shared program ledger is dormant: no command or setting activates it. While it has no gate row, or every gate is `disabled`, jobs run as described above. In any other gate mode:

| Route | Behaviour |
| --- | --- |
| Tool-agent chat (direct or gateway), `agent-http`, native subprocess, unrecognized | A queued job stays queued. Start and renewal return 403 `authorization_revoked`, and status reports `superseded`. |
| Native repository run | A queued run stays queued. A started run may finish, but each new provider request needs a call from the canonical ledger owner, which currently always refuses. |
| Demo | Unchanged; it contacts no provider. |

The gateway applies the same rule to every job, including one run by a worker that predates the gate: it refuses a new request with `inference_request_denied`, and stops an admitted request whose prompt has not been sent. A request already sent may finish and report its usage. A permit does not name a ledger call, so the gateway refuses prepared requests too; this must change before a production owner can prepare calls.

A run's cost, concurrency and allowance limits cover its ledger calls and its own records together, whatever the gate mode. `usage_usd` holds only the cost settled outside the ledger.

Hand-back, completion and cancellation keep working, and an effect recorded before the change can still be settled. The gate covers jobs in this database only. It does not stop a process that already holds a provider credential.

## Execution bounds

The agent max_steps bounds Sovite's tool-agent loop, not native CLI turns. The service and worker use execution timeouts, lease renewal and cancellation. The worker applies the lower of the grant timeout and SOVITE_JOB_TIMEOUT_SECONDS. New native launchers bound stdout to 4 MiB, suppress provider stderr and terminate their owned process group on cancellation or oversized output, including children surviving the leader.

Native internal provider calls do not each run the worker's outbound authorization callback; the service boundary, periodic authority renewal and final release check govern them. Technical retry and idempotent replay are separate from a provider controller's semantic repair/review loop. Runtime success and deployment qualification are not acceptance verdicts.

### Upstream interface references

The native routes follow [Codex CI/CD authentication](https://developers.openai.com/codex/auth/ci-cd-auth), [Codex configuration](https://developers.openai.com/codex/config-reference), [Claude Code authentication](https://code.claude.com/docs/en/authentication), [Claude CLI options](https://code.claude.com/docs/en/cli-reference), [OpenCode Go](https://opencode.ai/v2/docs/console/go/), and the [OpenCode v2 commands](https://opencode.ai/v2/docs/cli/commands/) and [configuration](https://opencode.ai/v2/docs/config/). Tests use synthetic credentials and responses, plus local subprocesses for cancellation/output bounds. They do not establish live subscription/account qualification.

## Private operator recipes and trigger occurrences

A private installation can opt into recipes in a PlatformBundle. A recipe
binds a direct flow grant, explicit input class, configured instructions and
a target enrollment reference. A reference records the declared target and
its enrollment revision digest. Live resource identity and source evidence
still require the appropriate existing resource owner. The first local smoke
uses a synthetic fixture. It does not collect cluster state.

Example addition to `config/platform.local.yaml` for a disposable installation:

```yaml
operator_recipes:
  - id: update-review
    name: Private update review (synthetic fixture)
    grant_id: change-assessment
    input_class: C2
    target:
      id: fixture
      enrollment_revision: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    task: Review the synthetic update evidence and report unknown coverage.
    schedule_utc: '09:00'
    event_enabled: true
```

The operator console offers **Draft recipe**. `POST /api/operator-recipes/validate` accepts `{recipe,expected_generation}` under private operator authority. It validates one new or replacement definition against a copy of the exact active bundle and returns the recipe, revision digest and `preview_only: true`. Stale generation returns 409 and invalid configuration returns 422. It performs no activation, schedule or task admission. The downloaded JSON fragment is for inserting or replacing the entry in the existing version-controlled `operator_recipes` list. Run the existing bundle validation and activation workflow after reviewing the change; the target enrollment reference remains a declared identity until its resource owner observes it.

Activate the bundle through its normal configuration workflow. The new
**Recipes** operator page shows the current generation, calculated recipe
revision, declared target, grant and authorized route preview, current UTC
slot and the latest 100 admitted occurrences. Select **Run now** to exercise
normal admission, worker execution and the operator-only task result. The
fixture's model remains synthetic. An `available` recipe means its configured
admission currently passes the grant and qualification checks. Live provider,
cluster and source availability require separate evidence.

`GET /api/operator-recipes` returns the list, scheduler setting, and recent
admitted occurrences. `POST /api/operator-recipes/{recipe_id}/occurrences`
accepts the following closed JSON body:

```json
{
  "expected_generation": "sha256:<exact activated bundle digest>",
  "recipe_revision": "sha256:<exact listed recipe digest>",
  "target_id": "fixture",
  "target_enrollment_revision": "sha256:<exact listed enrollment digest>",
  "trigger": "manual",
  "trigger_id": "operator-chosen-stable-request-id",
  "source_revision": "<exact Git SHA if supplied>"
}
```

The `source_revision` field is optional. Releases and approvals of supplied
facts belong to their existing owners. A configured source revision, if any,
fixes the permitted revision. Events require `event_enabled: true`, an exact
source revision, and a stable event identity. Submit the same identity and
body on replay. The request returns a normal operator Job with
`resolved.operator_occurrence` containing its recipe, generation, target,
trigger and source provenance. Requests cannot supply instructions, arbitrary
context, grants, providers or credentials. A changed input under an existing
occurrence identity conflicts. Recipe revisions are immutable. Replays of
previously admitted requests after activation or pause recover the original
Job. New admissions require the exact active generation.

A daily UTC schedule uses `trigger: schedule` and `trigger_id: YYYY-MM-DD` for
the UTC day. The owner admits the slot only after its configured time on that
day. It uses only a configured source revision if one exists. After a restart,
the current day's eligible slot can admit once. Earlier missed days are
skipped. A missing occurrence is an unknown admission result until the owner
confirms it. Enable polling on a private control API with
`SOVITE_OPERATOR_RECIPES_SCHEDULER_ENABLED=true`. All replicas may poll, with
admission and deduplication serialized by existing task owner transactions.
An external scheduler can also call the operator occurrence endpoint with
the same slot identity. The built-in scheduler defaults to disabled. For Helm, its opt-in value is
`control.operatorRecipesSchedulerEnabled`.

### Calendar and interval schedules

Use one `schedule` in place of `schedule_utc`. For example, to run at 09:00 on
Mondays and Fridays in Helsinki, even as the UTC offset changes, add this
fragment to the recipe.

```yaml
schedule:
  at: '09:00'
  timezone: Europe/Helsinki
  weekdays: [mon, fri]
  missed: run_once
```

Omit `weekdays` for every day. Names run from `mon` through `sun`. Omit
`timezone` for UTC. Install IANA zone data on control and worker hosts and
keep versions aligned. Unknown zones fail bundle validation. A nonexistent
local minute in a spring gap has no slot. A repeated minute in an autumn
fold has one slot at its earlier instant.

For a fixed interval, use `schedule: {interval_minutes: 15, missed: skip}`.
Intervals of 1 through 525600 minutes start at multiples of that period since
the Unix epoch, independent of local clocks and process restarts.

Both forms require `missed`. With `skip`, a slot is eligible only during its
scheduled minute. With `run_once`, only the most recent slot is eligible,
including at first activation and after downtime or pause. Polling every 30
seconds never drains a backlog. Rich schedules use UTC trigger IDs such as
`2026-03-30T06:00Z`. The Recipes view and `GET /api/operator-recipes` show the
next nominal UTC slot (`next_run_at`) even when polling is disabled or the
recipe is paused. `current_slot` describes eligibility, not successful admission.
For rich schedules the recipe ID and UTC slot identify one run. Editing the
recipe, including its target, cannot repeat that slot. A schedule change can
make a different slot eligible immediately. Legacy daily UTC schedules retain
their revision-specific keys. A replica missing zone data skips only that
schedule and reports `schedule_error` as `schedule_timezone_unavailable` with
both slot times null. Polling needs database access and no new inbound route.

### Signed event intake

The private control API registers `POST /api/recipe-events/{source}` only when
`SOVITE_RECIPE_EVENT_SOURCES_FILE` points to a nonempty JSON map of sources.
Mount a read-only secret file on control replicas, outside the policy bundle,
and restart them to change it. Replace both placeholders below with distinct
random secrets of at least 32 characters. Use a separate source for each trust
boundary. In Helm set `control.recipeEventSourcesSecret` to an existing
Secret name in the release namespace. Put the JSON map in its `sources.json`
key. Control mounts that key read-only at `/recipe-events/sources.json` and
sets the environment variable above. The default empty name mounts nothing.
Neither the receiver nor the scheduler is enabled by chart defaults.

```json
{
  "forge": {"kind": "github", "secret": "<dedicated GitHub webhook secret>"},
  "ci": {"kind": "generic", "secret": "<dedicated CI sender secret>"}
}
```

Allow inbound HTTPS POST from the sender to its exact path only. Keep the
operator API private. Limit request rates and body sizes at the proxy, preserve
the exact bytes and signature headers, and disable request body logging.
No outbound forge access, operator token or terminal is needed. The receiver
only requests a normal queued occurrence. Keep the site's worker running.

Add an exact `event_binding` to an ordinary recipe. This example assumes its
existing `input_class` is `C2`.

```yaml
event_enabled: true
event_binding:
  source: forge
  event: pull_request
  repository: org/repo
  actions: [opened, synchronize]
  sender_associations: [OWNER, MEMBER, COLLABORATOR]
  task_data:
    class: C2
    fields: [repository, ref, number, title]
```

The source, event and repository tuple must be unique. Omit the repository
only for generic messages that omit it. No wildcards apply. Existing internal
events need no binding. Review packets still require their collector.
Omit `task_data` to pass no fields. Every listed field must be present. Its
class must equal the recipe input class. The task keeps the recipe's fixed
`instructions` and puts the selected values under `event_data.fields` with
`event_data.class`. Treat titles as untrusted model input. Use a least-privilege
grant and omit titles whenever possible. JSON separation cannot guarantee
that a model will disregard a malicious title.

Both senders send UTF-8 JSON of at most 65536 bytes (also subject to the
site request cap) with one `X-Hub-Signature-256` header. Compute its value as
`"sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()`.
The signed time must be within 300 seconds of the receiver clock in either
direction. Synchronize clocks. Retrying requires the same delivery ID and
exact body. Only a previously reserved delivery can resume admission outside
that window, for up to 24 hours after the first reservation. Retries do
not extend this limit. For older receipts without a reservation time the
limit starts at the signed timestamp. Later attempts return HTTP 422
`expired`. Pushes with many commits and pull requests with long bodies can
exceed the 65,536-byte cap even when no task fields are requested. The
receiver returns HTTP 413 with reason `oversized` before authentication.

For GitHub, choose JSON webhooks and retain `X-GitHub-Delivery` and
`X-GitHub-Event`. The body must confirm the event type. Set the repository
selector to `repository.full_name`. The following events use these signed
fields for freshness and source provenance.

| GitHub event | Policy event | Signed time | Exact source revision |
|---|---|---|---|
| push (excluding deletion) | push | repository.pushed_at | after |
| pull_request | pull_request | pull_request.updated_at | pull_request.head.sha |
| check_run with completed action | check_completed | check_run.completed_at | check_run.head_sha |
| issues | issue | issue.updated_at | configured on recipe |
| issue_comment | comment | comment.updated_at | configured on recipe |

On a public repository the webhook secret authenticates GitHub. It says
nothing about the permissions of the person who caused the event. The
defaults below apply when the corresponding selector is omitted.

| Policy event | Who can trigger it by default | How to widen or restrict it |
|---|---|---|
| push | Nobody until a ref is named. Then anyone able to push to that ref. | Set `refs: [refs/heads/main]` and list each additional full ref explicitly. Deletions are always refused. |
| pull_request | Anyone who can open, reopen or update a PR head, including outside fork authors. | Replace `actions: [opened, reopened, synchronize]` to include e.g. `closed` or `labeled`. Use `sender_associations` to restrict authors. |
| check_completed | Any check provider that can complete a check run, including failed checks and checks caused by outside PRs. | Only `completed` is supported. Use a dedicated source and repository to limit trust. |
| issue | Anyone who can open an issue. | Replace `actions: [opened]` to include other actions. Restrict with `sender_associations`. |
| comment | Owners, members and collaborators creating issue or PR comments. | Replace `actions: [created]` to add `edited` or `deleted`. Replace `sender_associations: [OWNER, MEMBER, COLLABORATOR]` to include e.g. `CONTRIBUTOR` or `NONE` (unassociated users). |

Selectors are exact, case-sensitive lists. All configured selectors must
match. GitHub association checks require the signed sender ID to equal
the PR, issue or comment author's ID and use that object's
`author_association`. Another user's edit or label cannot borrow the
author's association. Missing evidence never matches an association list,
including on pushes and checks. Pushes have no action. Leave `actions`
unset for them. A selector mismatch records `no_match` and starts no job.

For pushes, `refs` selects the full signed ref, such as `refs/heads/main`.
For pull requests, `refs: [main]` selects the target branch
(`pull_request.base.ref`). A missing base cannot match. A requested task
field `ref` still describes the PR head branch alongside the head revision.
Policy rejects `refs` for the event names `issue`, `comment` and
`check_completed`, including when used by generic sources.

Pull requests, issues and comments supply the object number and title.
Comment bodies never enter the task.
Older object timestamps can cause a delayed or redelivered webhook to expire.
Even when `deleted` is enabled, the 300-second window uses the comment's own
`comment.updated_at`. Deleting an hour-old, unedited comment returns
HTTP 422 `expired` even if GitHub delivers the deletion immediately.

For a generic source anyone holding its secret can assert the event and
all fields. No GitHub defaults apply. Optional `actions`, `refs` and
`sender_associations` select the signed top-level `action`, `ref` and
`sender_association` respectively.

A generic sender can use this body with a matching `source: ci`, `event: build`
rule. Replace the example timestamp with current integer Unix seconds and use
a fresh ID per delivery (1–128 ASCII characters, starting with an alphanumeric,
then alphanumerics or `._:-`).

```json
{"delivery_id":"build-42","event":"build","timestamp":1735689600,
 "source_revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "repository":"org/repo","ref":"refs/heads/main","number":42,"title":"Build finished"}
```

A configured revision fixes the permitted source. Otherwise the sender must
supply a 40- or 64-digit lowercase hexadecimal revision. Optional data uses
an owner/name pair (up to 100 ASCII characters each, including names like
`org/.github`), a simple ref (up to 255 ASCII characters including `@`, `#`
and `/`), a positive integer through 2147483647, and a nonblank title of up
to 200 Unicode code points. Titles allow Unicode spaces, soft hyphens and
emoji sequences. They exclude C0/C1 controls, DEL and Unicode bidi controls.
These task bounds apply only to requested fields.
Overlong or invalid requested values receive HTTP 422 `invalid_event_data`
without truncation. Repository matching, envelope and revision checks
always apply. Extra payload keys cannot set policy or enter the task.

`GET /api/operator-recipes/deliveries` requires operator access. It returns
per-process `unauthenticated_refusals` counts by reason (reset on restart)
and authenticated entries in arrival order, newest first. The last 100
ignored entries (duplicates and nonmatches) and the last 100 other entries
share one view with independent limits. The operator recipe list also
includes these refusal counts when intake is enabled. An interrupted
admission shows as `pending` until completion or history eviction.
Unknown sources and invalid or missing signatures all return HTTP 401
`invalid_signature` when intake is enabled. Pre-authentication failures never
write history. Authenticated entries show time, reason, and when available
a source, hashed delivery identity and recipe ID. A 202 means admitted, a
200 indicates an ignored duplicate or no match, and a 4xx indicates refusal.
Reusing an ID with different bytes returns 409. Source-scoped receipt hashes
persist across restarts and policy changes, including for unmatched events.
GitHub body hashes also prevent replay under a different unsigned ID.
A retry after interruption uses the original generation and occurrence
identity. A terminal refusal by the owner requires a new delivery after the
underlying condition changes. Monitor database growth since durable replay
keys have no automatic expiry.

### Collector and operator controls

Recipes with a `review_packet` binding report `collector_required`; the ordinary
operator occurrence endpoint cannot admit them. A named caller from that recipe's
existing grant submits to `POST /api/operator-recipes/{recipe_id}/review-packets`
using the occurrence fields above plus `packet` and `packet_digest` (`sha256:`
over sorted-key compact UTF-8 JSON with no trailing newline). The configured cluster UID, Flux source name, collector
version, source-script and dependency digests, enrolled `base_revision`, requested head, target enrollment,
and freshness window are checked by the owner. Only live packets with a stable
source artifact bracket are admitted. Packet text is treated as evidence data and
is retained with the private task context; the packet's claims do not grant
authority or establish approval. The caller response is the normal scoped receipt
projection (`receipt` and `status`). The grant must use reference-only caller receipts, an internal no-tools harness, and operator-owned private inference, compute and state. Generic caller admission to the enrolled packet grant is refused.

The site integration seam is a site-side scheduled, manual, or event collector:
run the Appservice exact-basis collector against the enrolled cluster/source and
the recipe's configured base plus requested head, compact and hash its packet,
then POST the closed binding and packet body with the enrolled named caller token.
Retry the identical body and trigger identity after an uncertain response. Sovite
does not yet schedule or invoke that collector; its existing scheduler rejects
packet-required recipes. Collector credential storage and the site's scheduler or
event wiring remain site-owned. Constructed fixture packets are for synthetic
tests only and are refused as observations.

`POST /api/operator-recipes/{recipe_id}/pause` and `/resume` accept the same
four binding fields and a bounded `reason`. A durable pause survives restart
and recipe edits under the same ID. It prevents new occurrences, including
scheduled and manual work. Existing Jobs retain their grant and cancellation
controls. These endpoints require operator authentication, including the
existing origin checks for cookie-authenticated mutations. Hosted
installations refuse the new recipe definitions until that profile is
qualified. The workflow reuses Job and metadata storage, with no second
execution queue or database migration.

Focused local smoke: `python -m pytest -q tests/test_operator_recipes.py`.
The same test suite covers independent SQLite connections and, with
`SOVITE_TEST_POSTGRES_URL` set to a disposable database, PostgreSQL.
