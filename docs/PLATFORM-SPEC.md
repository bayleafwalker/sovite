# Sovite — a provisioned platform for mixed model and agent estates

19 October 2026 · revised from the Tulli proposal; class-aware delivery and subscription bindings updated 22 October 2026; Vuoro relationship, operating modes, implementation status and glossary updated 7 November 2026

## Product decision

Build the complete operating platform and assess it through sustained use. The release includes serving bindings, native and specialist harnesses, agent packages, compute placement, private state, delegation, qualification, operational controls and an operator console. Installation, configuration changes, failure handling and recovery belong to the product from the outset.

The useful question is whether operating this installation improves the work: can a native cloud assistant delegate restricted tasks to a capable private agent, can the operator understand and change the resolved setup, and can the system retain its boundaries through an outage or replacement? Individual checks support that assessment. They do not determine the product's initial scope.

After using the whole, remove components whose operational contribution does not justify their maintenance. Preserve their interfaces and exportable state so simplification does not require rebuilding the estate.

## Name

**Sovite Platform** is the working name. The fitting between parts is the central product idea: a model, serving engine, harness, agent package, host and policy can be selected independently, then bound into an explicit operating combination.

Tulli described the flow-control responsibility well, but made customs and crossings sound like the whole product. The revised platform also provisions workloads, manages their lifecycle and supports day-to-day operations. Telakka and Laituri were considered for their assembly and infrastructure meaning; both have adjacent public Docker tooling names. Sovite also has existing software uses, so the working name is an architectural choice rather than a claim to an available public brand or package namespace.

The display name is configurable. The source package, command and environment prefix in this release are `sovite`, `sovite` and `SOVITE_`.

## Thesis

Sovite assembles a mixed agent estate from replaceable packages and owns the resolved deployment and operating contract. It keeps the native harness visible, treats information placement as a first-class constraint, and gives operators a complete workflow for installing, changing, observing and recovering the system.

A caller can keep its native environment and delegate a bounded task through MCP. Installed grants select the agent, model, tools, execution and state destinations. These bindings can use private or public model services where the declared data class permits the crossing; restricted inputs require private-boundary inference. The caller receives an independent receipt and can receive content only under the installed result contract, output class and current reader authority.

A specialist Kubernetes agent is another package in the same installation. Its model can be fine-tuned or general-purpose, and its harness can be independently developed. The platform records the actual combination, restricts its declared tool authority and directs work to its configured compute pool. Model competence remains something to establish against the intended task.

## The separation to preserve

The data-platform analogy is useful because durable state and replaceable execution have different lifecycles. The database and artifact store outlive API instances, worker processes and model-serving pods. A serving pool can be replaced without moving the job ledger. An agent package can change without owning the GPU scheduler. A native caller does not need to adopt the private agent's harness.

Some layers remain coupled by their interfaces. A model's tool behavior affects the harness; a serving API must preserve the protocol the harness uses; memory and context requirements constrain compute placement. Sovite exposes those dependencies and qualifies resolved combinations. It does not promise that arbitrary combinations behave equivalently.

| Package or binding | Independently configured content | Compatibility that must remain explicit |
| --- | --- | --- |
| Model | Identifier, model name, parameters and supported content or provider-service identity | Context requirements, tool behavior, reasoning behavior and intended task quality; provider identity does not prove immutable weights |
| Serving | Adapter, protocol, endpoint and destination | Streaming and continuation semantics; model identity behind the endpoint |
| Harness | Kind, image/digest, version, capability declarations and service interface | Native tools, state lifecycle, cancellation and provider protocol |
| Agent | Harness/model references, instructions, allowed tools and execution bounds | The actual procedure and authority available to the agent |
| Compute | Pool identity, deployment kind, namespace and resource profile | Available resources, isolation and destination clearance |
| State | Database and artifact-store placement | Durability, privacy, recovery and qualification binding |
| Flow grant | Caller, agent, class, compute, destinations and return behavior | Current authority at admission, execution and release |

Model weights remain in the serving system's managed cache or provisioned model volume. Workload images use normal container packaging. The first release records those bindings and verifies supported model identities; it does not provide a second general-purpose OCI registry implementation.

## Caller discovery and external preferences

Caller-scoped discovery exposes installed candidate declarations and labelled current
policy facts under an installed metadata class and caller clearance. It creates no
reservation or live-account qualification. Preferences and spending decisions remain
with the coordinator; a declared interactive authentication path does not establish
human presence or effect authority. Attempt lineage records provenance separately
from authorized artifact reuse. See [the concrete contract](CALLER-DISCOVERY.md).

## Release architecture

```mermaid
flowchart TD
    Git["Reviewed configuration"] --> Control["Control plane and qualification"]
    Caller["Native caller"] --> Receipt["MCP and scoped results"]
    Receipt --> Control
    Operator["Private operator console"] --> Control
    Control --> Queue["Durable jobs and grants"]
    Queue --> Worker["Bound compute pool"]
    Worker --> Diagnostic["Bounded diagnostic harness"]
    Worker --> Native["Isolated native harness"]
    Diagnostic --> Model["Policy-selected model service"]
    Native --> Model
    Diagnostic --> Tools["Scoped production tools"]
    Worker --> Artifacts["Private artifacts"]
    Control --> Artifacts
```

The diagram describes responsibilities. A local assessment can place several services on one host; the private distribution separates them into services or pods. Placement claims become meaningful only when the target's actual resources and network controls have been observed.

### Control plane

The control API imports a validated `PlatformBundle` into durable revision storage. It exposes the operator application and a deliberately small caller surface. The database holds jobs, leases, configuration revisions, runtime inhibits, sessions, qualifications and audit records. Private result bodies are stored through a filesystem or S3 backend.

The resolved job snapshot includes its grant, agent, model, harness, tools, compute and destinations. A canonical generation digest covers the declared bundle. Signed qualifications also bind nonsecret runtime settings, including the actual database target, artifact placement, public origin and security settings. Moving those services invalidates an existing qualification. Credential rotation does not require recording secrets in the evidence.

The implementation uses a shared database-backed job queue and transactional state transitions. Workers claim only their configured compute pool. A lease prevents a late or duplicate worker from publishing a result after ownership has moved. Jobs are claimed oldest first, but a model's `max_concurrency` caps how many of its jobs run at once; a worker passes over a job whose model is at its limit and takes the next job for another model. With more than one worker, a slow model therefore cannot hold every worker while jobs for a faster model wait. On PostgreSQL, claims serialize on an advisory lock so concurrent workers cannot both see the same free slot.

### Execution plane

Ollama provides local model serving. The diagnostic harness implements a bounded tool-calling procedure over configured model endpoints and an explicit tool allowlist. Fixed native services support Codex, Claude Code and OpenCode, with explicit provider and credential bindings, their own small durable execution ledger and no control-plane database, artifact or operator credentials. The fixed subscription and Go services produce answers in fresh task directories with native tools denied. Separate [coordinator harnesses](repository-runtime.md#development-coordinator-sessions) allow Claude Code or Codex tools only in development on declared synthetic repositories. [Real repository qualification](repository-runtime.md#boundary-before-real-work) remains required.

The agent's `max_steps` setting bounds iterations in the diagnostic `tool-agent` harness. Native CLIs retain their own internal task loops; Sovite bounds execution with service and job timeouts, lease renewal, bounded output and process-group cancellation. Sovite does not enforce a native CLI turn count.

An external agent can implement the HTTP task contract and retain its own internal harness. It receives a task identity, fixed agent identity, configuration revision and task input. Configuration-selected endpoints, authentication references and cancellation behavior remain explicit. Completed output returns to the private worker; the public caller never receives the external agent's internal task interface.

The release includes direct, namespace-scoped Kubernetes read operations and a fixed-endpoint HTTP tool adapter. It does not expose an arbitrary Kubernetes command tool. A production read can contain restricted data even if its API verb is read-only; tool arguments and results both participate in the class calculation.

### Operator experience

The console provides eight connected views: overview, deployments, component catalog, grants, tasks, receipts, qualifications and audit. It shows configured bindings, observed worker activity and current authority separately. A deployment revision is a configuration fact; it is not rendered as proof that a Kubernetes rollout has completed.

The operator can submit and cancel work, inspect a job's resolved combination, deliberately open its private result, inhibit or resume a grant, and inspect the evidence and audit records supporting the current state. Full artifacts are not fetched automatically when opening a task view.

Desired configuration is changed through a validated bundle and deployment tooling. Runtime inhibit/resume is a separate operational write path. An inhibit can reduce authority immediately; clearing it cannot override a disabled grant or a missing current qualification.

## Configuration contract

The release accepts strict `PlatformBundle` schemas `sovite.platform/v1alpha1` and `sovite.platform/v1alpha2`, with arrays of identified objects. Both reject unknown fields, duplicate identifiers, unresolved references and unsupported return or outage modes. YAML duplicate keys are also rejected. Existing v1alpha1 bundles retain their original contents and generation hashes; no placement, retention or identity defaults are inserted.

| Object | Responsibility |
| --- | --- |
| Data class | Define an explicit ordered information ladder |
| Destination | Declare a receiving site's clearance, kind and exact host bindings where applicable |
| Model | Bind a model identity to its serving protocol and inference destination |
| Harness | Describe a native, bounded or externally deployed execution package |
| Tool | Declare allowed operations, argument/result classes and destination |
| Agent | Bind instructions, harness, model and tools |
| Compute | Name the worker pool and its deployment placement |
| Grant | Authorize particular callers and an agent at particular classes and sites |
| Profile | Describe the composition of an installed environment |

The reference class ladder is C0 public, C1 operational metadata, C2 confidential and C3 restricted production data. An omitted job or workflow `input_class` selects the highest-ranked installed class. Tool results can raise the effective context class. The output declaration must dominate the input and tool-result classes. The model, compute and state destinations must be cleared for that context. Each tool must also be permitted to receive the agent's arguments. A destination's explicit `boundary` is `private` or `public`; omission derives private for local/private kinds and public for cloud. Restricted inference requires a private boundary as well as sufficient clearance.

The `reference` return contract preserves the receipt and fixed-status projection. The `class-aware` contract permits content only when the declared output class fits the caller's clearance and current authority. Exact `result_readers` identities give orchestration or review roles scoped access to an artifact without operator-wide access; a receipt alone grants no such authority. Every read checks the producing job's current generation, qualification, inhibits and artifact identity, including a second authority check after storage I/O.

An installed `output_contracts` entry can authorize a specific class reduction or private-to-public transfer. Its approver records a decision over an exact source artifact digest, exact output bytes, contract revision, permitted destinations and pinned evidence references. A downstream role receives only those approved bytes through the declared transfer. The API records and enforces this approval; it does not establish that a transformation is safe from an agent's class label or self-assessment. See [the API contract](API_CONTRACT.md#approved-output-and-declassification) and [delivery workflows](WORKFLOWS.md) for the concrete admission and transfer contracts.

```yaml
apiVersion: sovite.platform/v1alpha1
kind: PlatformBundle
# Other package definitions omitted in this explanatory fragment.
grants:
  - id: incident-forensics
    agent: incident-review
    callers: [cloud-codex, operations]
    input_class: C3
    output_class: C3
    compute: local
    state_destination: private-state
    telemetry_destination: operations
    telemetry_class: C1
    receipt_class: C1
    caller_clearance: C1
    return_contract: reference
    enabled: true
    on_outage: queue
    max_attempts: 3
    timeout_seconds: 600
```

The actual examples are complete validated files: `platform.local.yaml`, `platform.ollama.yaml` and `platform.kubernetes.yaml`.

### v1alpha2 model binding declarations

The JSON schemas are [`platform.schema.json`](../config/platform.schema.json) (v1alpha1) and [`platform.v1alpha2.schema.json`](../config/platform.v1alpha2.schema.json). The compiler selects by `apiVersion`; schema validation is followed by reference, placement and protocol checks.

Gateway bindings have a **local opt-in P08 execution candidate** for remote `tool-agent` jobs using an `openai-compatible` Chat binding. The worker sends the exact binding request through the gateway inference origin with the started job's one-time capability, job, generation, workload, fence and bounded deadline. Missing capability/configuration, unsupported harnesses and protocol errors fail closed; no direct endpoint substitution occurs (`EXACT_BINDING`, `PIN_BEFORE_PROMPT`). The default SQL/S3 worker and native harnesses still refuse gateway bindings. This source candidate does not establish runtime identity, cancellation, availability, retention enforcement, deployment or qualification.

| Area | v1alpha2 declaration |
| --- | --- |
| Root | Required `restricted_class` references the data-class threshold by rank, normally `C3`; required `connector_roles` array |
| Every destination | Required `trust_tier`: `operator-owned`, `rented` or `provider`; required `retention` object |
| Retention | Required booleans `prompt_logging`, `response_logging`, `persistent_context`; all three must be false at every inference destination |
| Memory cache | Required `retention.in_memory_cache` with `scope: job`, positive integer `max_seconds`, and explicit boolean `clear_on_cancel` and `clear_on_session_close`; only the specified job scope is accepted initially |
| Restricted rented destination | `restricted_clearance` with a nonempty, unique `classes` array and nonblank `rationale` and `authorization_ref`; classes must resolve, meet the restricted threshold and fit ordinary destination clearance |
| Connector role | Unique `id`, `destination`, SHA-256 `helper_image_digest` and `engine_image_digest` |
| Model binding | Required `enabled`; gateway bindings also require `connection`, `identity`, `wire_api`, `max_concurrency`, `timeout_seconds`, `first_token_timeout_seconds` and `cancel_bound_seconds` |
| Connection | `kind: model-gateway` and `enrollment_role` referencing a connector role at exactly the binding's destination |
| Identity | `protocol: helper-signed-v1`; `pinning: required` requires nonblank `engine_version` and SHA-256 `weights_manifest_digest`; enforced mode requires this pinning policy |
| Development identity | `pinning: unpinned-development` permits absent engine/weight pins only in development mode; the declaration remains visible in recipes and flow projections |
| Operational bounds | Concurrency retains the existing 1–64 range. All three model deadlines are explicit positive integers, at most 600 seconds; first-token timeout and cancellation bound cannot exceed the inference timeout (`BOUNDED_STOP`) |
| Grant availability | Positive integer `availability_wait_seconds`, separate from attempt timeout and `max_attempts`; no infinite wait (`AVAILABILITY_NOT_COMPETENCE`) |

Effective context is the maximum rank of the grant input, declared output and **every permitted tool result**. The declared output must still dominate input and tool results. Ordinary clearance checks remain mandatory. At or above `restricted_class`, a rented receiving destination additionally needs the exact effective class named in `restricted_clearance.classes`; a high ordinary clearance alone is insufficient. This applies to inference, execution, private state, tool arguments/results and declared telemetry. Higher classes require their own explicit authorization. Tool declarations are checked even when unreferenced.

Retention is required on every declared destination, including unreferenced destinations. For provider inference, the declaration covers both helper and upstream provider. Cache scope, lifetime and cleanup flags are qualified operational declarations, not evidence that cleanup occurs; accepting YAML does not implement or qualify a cache. No persistent context or prompt/response logging is permitted for inference.

Gateway models cannot carry worker-selectable `endpoint`, `base_url`, `api_key_env`, `credential` or worker `tls_trust` configuration. Legacy `digest`, `identity_protocol` and `identity_endpoint` cannot coexist with the new gateway identity. An Ollama manifest digest is not a weight-file hash. Tool-agent bindings require Chat; the local Codex route requires an OpenAI-compatible Responses binding, including `agent-http` harnesses declaring the `native-codex` capability. The separate `codex-subscription` route uses native ChatGPT authentication and exact model selection. No protocol translation is implied. Connector roles pin helper and engine images in both modes.

The migration reader accepts generic direct Ollama/OpenAI-compatible endpoints in v1alpha2 **development mode only**, using the legacy identity fields. The explicit private `operator-peer` protocol described below requires independently attested runtime identity in enforced mode. New gateway identity/deadline fields without a connection are rejected. Enforced v1alpha2 requires gateway connections for those local/generic bindings. Explicit `codex-subscription`, `claude-subscription` and `opencode-go` bindings are also supported in self-hosted enforced installations with public-boundary destinations and the corresponding native or Go adapter. They declare provider/model service identity and do not claim verified immutable model weights. The narrower service-only hosting envelope still permits internal model-gateway connections only. See [subscription authentication and native limits](API_CONTRACT.md#native-authentication-and-provider-selection).

Availability waiting uses the strict bundle-wide rule: when any v1alpha2 model declares a gateway connection, **every** grant must provide `availability_wait_seconds`, including disabled grants and grants targeting a development legacy binding. Omitted `on_outage` is treated as queue for this validation requirement, without inserting a value. There is no fallback or provisioning action.

The generation hashes the complete declared bundle. v1alpha2 flow projections include full destination, model, connector-role and grant declarations plus `restricted_class`, so placement, retention, identity, clearance and all deadlines remain inspectable. Resolved job recipes also retain the selected connector role and restricted threshold. These additions do not change v1alpha1 projections or recipe contents.

### Binding inhibit storage and database upgrade

`sovite db migrate` upgrades schemas through ordered versions using the existing `platform_metadata.schema_version` mechanism. Schema 6 adds resource gateway enrollments, trusted workload scopes, explicit C1 output grants and bounded owner requests/results. Unknown/newer versions and incomplete existing schemas are rejected before DDL. Existing jobs, bundle revisions, grant inhibits, sessions, qualifications and audit history are preserved; bundle generations are unchanged. `sovite db check` checks compatibility without writing. Platform/API/worker startup is check-only for both `SOVITE_DATABASE_MIGRATE=startup` and `never`; fresh and older databases require an explicit offline `sovite db migrate` before startup. `SOVITE_DATABASE_SCHEMA` selects a pre-provisioned PostgreSQL schema using qualified table references; SQLite rejects it. See [database operations](OPERATIONS.md#database-migrations-and-hosted-startup) for error codes, settings and role grants.

Binding state is separate from bundle `models[].enabled` and observed availability. This release provides ORM storage/readback only: it creates no automatic binding-state rows, operator endpoint, scheduler behavior or inference authority checks for this state. Those behaviors belong to later gateway/lifecycle PRs. SQLite upgrade tests run by default; PostgreSQL upgrade tests use isolated temporary schemas when `SOVITE_TEST_POSTGRES_URL` is set (otherwise skipped).

## Information and authority boundaries

The public receipt is independent from the private job identity. It is not a bearer capability for reading the artifact. Receipt lookups authenticate the caller and recheck current authority. The operator interface requires a separate role and can access private results inside the approved operator environment.

The MCP interface implements an explicit method and tool allowlist, including class-aware task projections and the scoped `read_result` tool. It does not expose arbitrary resources, sampling, notifications or model-generated errors. Reference contracts retain the original two-field receipt/status projection. Content release requires the installed class-aware or scoped-reader authority; an external provider's task handle is never treated as a Sovite read credential.

Each enforcement point has its own duty. Application checks bind identity and current grants. The artifact store holds private bodies. The native service isolates its execution identity from the control plane. Kubernetes network rules constrain reachable destinations. Qualification verifies trusted evidence over declared and runtime bindings. These duties complement one another; a signature does not enforce networking and a network rule does not authorize a receipt.

The Kubernetes distribution denies ingress and egress by default, then permits the declared service relationships. Cilium DNS rules allow exact required names. Model staging has a separate lifecycle from inference; runtime model services have no general registry or cloud-inference route. Tool services and external state need corresponding site-specific rules and evidence.

Bounded statuses still carry information through existence and timing. Receipt-only output reduces the explicit payload surface; it does not prove the absence of every covert channel. The trusted control plane and operator remain within the security boundary.

## End-to-end operating workflows

### Native caller delegates classified work

The caller submits a task under an allowed grant. Admission checks identity, current class constraints, runtime inhibits and qualification. The control plane creates an idempotent durable job and a separate receipt. A worker claims it in the configured pool and rechecks authority before outbound model or tool requests.

The agent runs against the installed model and declared tools under the permitted information boundary. The worker persists the full artifact and its content hash. A transaction then rechecks current authority, records the result projection and appends audit events. Only after that transaction can an available result be observed. Operators can open the artifact through the operator API; callers and scoped readers receive content only through their currently authorized result contract. Class reduction or a private-to-public workflow transfer requires a recorded output approval over the exact content.

The recorded event means release was authorized and persisted. It does not assert that a remote client received a particular network response.

### An agent or model changes

A reviewed bundle changes the relevant package references or settings. The compiler validates its complete reference graph. The operator activates the new generation and collects qualification for its actual installation. Work bound to a superseded generation is blocked or receives cancellation intent; it does not silently continue against the new model or tool set.

The current implementation uses a whole-bundle generation. Even a small bundle edit can require requalification of the installation. That provides a simple, reviewable boundary for assessment. More granular qualification can be introduced if routine operation shows that this cost is material.

An application database transaction is not an atomic rollout of all cluster enforcement points. Deployment tooling stages the reviewed resources and records their binding; live deployment checks establish that the intended identities and policies are active before enforced work is qualified.

### The local model becomes unavailable

No fallback route is created. The worker records a bounded upstream error and moves eligible work into retry wait. Attempts and timeout limits prevent an indefinite invisible queue. The operator sees the failure and its configured recovery behavior.

If an external agent or potentially mutating tool may already have executed, an uncertain result does not trigger blind replay. The job remains blocked or failed with a fixed uncertainty code. Safe retries depend on a real idempotency guarantee or an explicitly read-only procedure.

### Authority is withdrawn during execution

An operational inhibit blocks new dispatch and marks active work for cancellation. Workers reauthorize at mediated outbound requests, lease renewal and release. Internal provider calls made by the separate native CLI are governed by the service boundary, periodic renewal and cancellation; they do not individually invoke the worker's authorization callback. External cancellation is a bounded best-effort request; an unreachable service may continue until its own timeout. The independent release check still prevents its result becoming publicly available.

Runtime inhibits survive configuration reloads. Restoring a backup inhibits all grants before reopening dispatch. Review desired policy, current trust, state placement and workload evidence before resuming. A policy rollback is an authority change that needs review; it is not an automatic instruction to clear an inhibit.

### A worker or installation is replaced

Job state and artifacts remain outside the worker process. A replacement worker can recover expired leases for safe procedures. A late original worker cannot publish under a lease it no longer owns. External execution with unknown effect status is preserved as uncertain.

The Compose backup tooling stops configured writers, captures database and artifact state, records hashes and preserves the prior running-service set. Restore verifies the archive and applies a recovery lock. Kubernetes installations use the target's PostgreSQL, object-store and CSI recovery mechanisms; the platform's contracts and state do not require adopting a new cluster backup system.

## Provisioned release

| Profile | Components and use |
| --- | --- |
| Local | Full console, control API, independent worker, SQLite, private filesystem artifacts, signed development qualification and explicit synthetic inference |
| Private Compose | Control, worker, PostgreSQL, Garage, Ollama, model staging, private networks and optional isolated native Codex service |
| Kubernetes | The same responsibilities as separately configured workloads, resource budgets, persistence, probes, scoped tool RBAC, default-deny rules, Cilium DNS controls and private ingress |

The profiles replace infrastructure bindings while retaining the operating model and UI. The source distribution contains installation, validation, image-locking, model-staging, qualification, export and recovery tooling.

The bundled state services are a reference installation. A site can supply its existing PostgreSQL, S3, ingress, storage classes and secret delivery. Secrets are injected as runtime references and are not included in source or qualification payloads. The optional deployment binding includes reviewed manifest and configuration identity; qualification still needs evidence from the actual target.

## Adopt and extend deliberately

The implemented release adopts ordinary serving, storage and deployment components. It supplies adapters where an existing runtime already owns useful behavior. Native Codex remains a maintained external CLI; specialist agents can remain separately deployed services.

The broader ecosystem remains relevant. KServe/llm-d can own larger serving pools, kagent can own an agent estate, and ToolHive/agentgateway can own MCP tool infrastructure. KitOps can own model artifact packaging. These are integration options with their own lifecycle and compatibility work. This source release does not claim an implemented controller or qualified adapter for every product in the earlier adopt map.

Sovite's product value is the installed combination: consistent package bindings, explicit information placement, durable private work, usable operations and evidence that remains intelligible when an upstream component changes. A provider catalog or a YAML wrapper alone does not establish that value.

## Whole-platform assessment

Assess the release through representative work and operating events. Keep capability, security, reliability and operator effort visible as separate outcomes.

| Scenario | What the complete installation should establish |
| --- | --- |
| Cloud-to-private incident delegation | Native caller remains useful; restricted tools/model/results stay in the intended environment |
| Private Kubernetes diagnostics | Allowed reads produce evidence useful to an operator, with no undeclared namespace or resource authority |
| Native code review | Actual CLI, model protocol, workspace tools and continuation behavior work together |
| Model replacement | Identity and configuration changes are visible, qualified and recoverable |
| Compute replacement | Durable work survives an execution-host change without granting a late worker release authority |
| Outage and cancellation | The operator understands queue and uncertainty states; no destination fallback occurs |
| Mid-run inhibit | Current authorization prevents further approved boundaries and public release as designed |
| Backup and restore | State can be recovered and authority is deliberately re-established |
| Routine operator work | The console and deployment tooling reduce the effort of understanding and changing the estate |
| Component removal | A component can be removed without losing durable work, evidence or the required interfaces |

The release report records actual execution evidence and remaining site-dependent checks. A successful small task is not a model-competence benchmark. Rendered network policy is not observed packet enforcement. A signed result records what the trusted issuer attested; it does not convert an unrun check into a passing one.

## Vuoro relationship

The earlier mapping remains useful, with a broader operating scope. FlowGrant governs information access and destinations; EffectGrant governs actions. Recipe and agent-profile revisions describe resolved packages. Qualifications map to experiments and evidence sets. Durable task state can feed a shared work queue, and the audit projection can feed an existing evidence stream or cockpit.

Those mappings describe integration boundaries. The original 19 October release did not write to a Vuoro service. Current source (0.1.16 onward, current release 0.1.25) has these Vuoro integration points. Each is opt-in and none changes Vuoro's contracts:

- **Owner catalog adapter** (`sovite/vuoro_adapter.py`, released 0.1.16): registers `sovite.task.request-v1` and `sovite.task.status-v1` into a Vuoro composition through `vuoro-adapter-kit`. Only a receipt, coarse status and integrity binding cross the boundary. The caller's Work authorization callback decides each call. See [the integration contract](integrations/vuoro-private-workflow.md).
- **Hosted compilation and activation** (released 0.1.17): these go through Sovite's authenticated control API, not direct database access.
- **Retained repository candidates** (`CandidatePublicationService`, source-only and disabled unless composed): this is the one path that writes to a Vuoro service. It sends an approved candidate export to a fixed Workspace target through the released `vuoro-client`. See [candidate retention](candidate-retention.md).
- **Generated contracts**: the execution, repository-repair and resource-owner v2 SDKs are generated by Vuoro's contract generator and validated by the pinned `vuoro-contracts` runtime. Sovite owns these contracts. Vuoro does not take over their meaning.

Vuoro and Sprintctl remain the source of truth for Work identity, readiness and acceptance. A Sovite receipt, lease or candidate never accepts Work. Duplicate state is replaced only when the complete workflow remains useful.

## Reference sources

- [Codex advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced) and [gateway compatibility](https://learn.chatgpt.com/docs/enterprise/gateway-compatibility): provider and native harness requirements.
- [Ollama API](https://docs.ollama.com/api/introduction) and [OpenAI compatibility](https://docs.ollama.com/api/openai-compatibility): adopted serving interfaces and their limits.
- [MCP HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) and [Tasks extension](https://tasks.extensions.modelcontextprotocol.io/specification/2026-07-28/tasks): explicit transport and result surfaces.
- [Cilium DNS policy](https://docs.cilium.io/en/stable/security/dns/): DNS and destination enforcement responsibilities.
- [kagent core concepts](https://www.kagent.dev/docs/kagent/1.x/about/core-concepts/) and [KServe configuration composition](https://kserve.github.io/website/docs/model-serving/generative-inference/llmisvc/llmisvc-config-composition): adjacent adopted-platform concepts.
- [FIDES](https://arxiv.org/html/2505.23643v2): information-flow reasoning and remaining implicit channels.

Implementation details and verification evidence are authoritative in the accompanying source release and `RELEASE-READINESS.md`.

## Gateway and execution authority (PR 3)

Status: **local opt-in P08 route for remote tool-agent Chat; default and native
worker routing remains absent**. The unscoped `require_model_adapter()` guard
still refuses gateway bindings; only a per-run `AdapterRunner` carrying the
one-time execution capability can use the inference client. This candidate
does not establish an enforced installation before worker/native routing and
network cutover are complete.

A gateway job claim creates an execution fence and a 256-bit random capability.
Only its SHA-256 digest is stored, in `execution_authority`; the raw capability is
a transient attribute of the claim result. Its context includes job, generation,
actual grant/caller/submission role, binding, lease owner, permitted workload and
attempt deadline. Capabilities expire after at most 60 seconds and never exceed
the attempt deadline. Recovery, hand-back, finalization and re-claim revoke or
replace them. Existing non-gateway recipes acquire no capability.

`Authority.authorize_request()` is the control transaction linearization point.
`Database.authority_lock()` serializes it with claim/recovery/renewal/finalization,
configuration activation, grant inhibit, binding inhibit and cancellation on both
SQLite and PostgreSQL. The same seven checks run on permit renewal and completion:

1. Capability digest/expiry and the authenticated execution workload.
2. Running job, exact fence, unchanged execution context, owner and live lease.
3. No job cancellation intent.
4. Current generation, grant/caller authority and trusted qualification.
5. Binding enabled, operational inhibit absent, compiled context clearance.
6. Exact live helper session, current enrollment, enrolled key and qualified pins.
7. Fixed operation, request size/digest/deadline and one active request per binding.

The private `/internal/authority/{action}` routes expose `start`, `open`, `hello`,
`touch`, `fence`, `authorize`, `renew` and `finish`. They require the dedicated
`SOVITE_AUTHORITY_TOKEN`, distinct from operator/caller tokens. The trusted gateway
authenticates execution workloads separately and forwards that identity; helper
certificates and asserted identity headers never authenticate workloads. The
in-process equivalent is `sovite.authority.Authority`. No inference body goes to
control: the gateway validates its strict operation schema and sends its size and
SHA-256 digest. Control independently verifies the signed preparation against it.

`helper_enrollments` holds preprovisioned certificate fingerprints, Ed25519 public
keys, installation/binding/role, certificate expiry and revocation state. It issues
no certificates. `helper_sessions` records the challenged, verified instance and
single gateway epoch. A second active session is rejected; explicit fencing is
required before replacement. Binding inhibit fences its sessions immediately in
control; the gateway closes them on its next control check.

`inference_requests` is a private ledger of request IDs, fence, binding/session,
workload, operation/body digest/size/deadline, permit digest/expiry and outcome. It
retains verified connection/preparation identity and stop confirmation, including
failed/cancelled requests. It stores no prompt, capability or raw permit. Request
IDs are never replayed. Terminal success requires a fresh control transaction;
late completion after lease loss or withdrawal is discarded. The gateway holds
the final chunk until that transaction accepts completion. Existing artifact
persistence and caller-release authorization remain independent (`RELEASE_RECHECK`).

Permits last at most three seconds, bounded further by lease, capability,
qualification and request expiry. They cannot be resurrected after expiry. Control
calls time out after one second; the gateway charges their entire round-trip time
against the relative TTL. It renews at most one second apart while preparing and
streaming. It authorizes before `prepare`, verifies request-scoped signed identity,
and rechecks control before `invoke` (`PIN_BEFORE_PROMPT`, `CURRENT_AUTHORITY`).

The gateway only uses the selected binding's session (`EXACT_BINDING`). Its
independent request task services renewal/cancel despite a full downstream output
queue. Disconnect, authority failure, deadline, cancellation and consumer abort
stop the stream and send `cancel`. Missing stop confirmation inhibits the binding
and records `model_cancel_unconfirmed`. Restart fences previous gateway sessions,
interrupts outstanding ledgers and inhibits bindings with uncertain generation;
it never resumes or replays inference (`NO_TRANSPARENT_REPLAY`). Single active
gateway operation is intentional; no HA ownership protocol is provided.

## Hosted policy envelope and qualification

Hosted mode is selected only by `SOVITE_HOSTING_ENVELOPE`, a host-controlled JSON
file implementing `sovite.hosting/v1`. Sovite defines its strict schema in
[`config/hosting.schema.json`](../config/hosting.schema.json) and its semantics in
[`sovite/hosting.py`](../sovite/hosting.py). The file is limited to 256 KiB;
duplicate keys, nonfinite numbers, unknown fields and unapproved service hosts
are refused. It is configuration authority, outside tenant bundle authorship;
protect both its delivery and the public-key trust configuration from tenant writes.

| Envelope field | Contract |
|---|---|
| `workspace`, `installation_id`, `revision` | Opaque workspace and installation identities; positive integer policy revision |
| `placement.namespace` | Host-selected Kubernetes namespace; bundle compute must match exactly |
| `placement.resources` | Total `max_replicas`, `max_cpu_millis`, `max_memory_bytes`; CPU/memory count every replica across every declared pool |
| `allowed_data_classes` | C0 plus explicitly approved C1; C2/C3 cannot be hosted content |
| `destinations` | Exact baseline destination declarations: private services with explicit hosts in the approved namespace and complete retention settings (logging, persistent context and cache bounds/cleanup) |
| `connector_kinds` | Only `model-gateway`; models contain no direct endpoint or upstream credential |
| `connector_image_digests` | Approved helper/engine package digests; tenant declarations cannot introduce arbitrary images |
| `harnesses` | Exact approved non-demo digest-pinned harness declarations; no image, executable or secret reference; any HTTP endpoint must be an approved internal service |

Hosted compilation requires an enforced v1alpha2 bundle. C0..C3 definitions may
remain as the classification vocabulary, with canonical ranks 0..3; every grant
class and destination clearance must be within the envelope. Disabled and unused
declarations are checked too. All tools are refused. Compute profiles declare only
replicas, CPU and memory; node selectors, worker images and extra placement controls
are refused. Labels remain declarations, not content classification: local-only
content must never be submitted through this profile.

A hosted generation hashes the bundle and the canonical envelope digest, revision,
workspace and installation identity. The runtime fingerprint also adds those
hosting fields alongside its existing database/schema, artifact, origin and
deployment binding. Placement or revision changes invalidate qualification even
if the bundle is unchanged. With no envelope, bundle generations and runtime
fingerprints retain their existing representation and operator qualifications.
No new database tables or migrations are needed: drafts reuse `bundle_revisions`
and signatures reuse `qualifications`.

Bundle authoring and activation are distinct authenticated roles. An `author`
submits/compiles drafts through `POST /api/bundles`; an `activator` selects a
compiled generation through `POST /api/bundles/{generation}/activate` when none is
active, and otherwise through `activate-if-current/{expected_current}`.
Compilation stores a revision without changing active authority. Activation
recompiles against the current envelope and preserves the existing supersession
and inhibit rules. First hosted startup does not activate the file automatically.
The operator retains operational duties, but cannot author or activate hosted
policy. Hosted `reload` is refused; the CLI uses `compile` then `activate GENERATION`.
Without an envelope the operator can perform both operations through Git/CLI as
before; bundle mutation HTTP routes are registered only in hosted mode.
These roles use the existing bearer/session mechanism and exact-origin cookie
checks; they do not introduce caller delegation.

Hosted qualification uses signed `sovite.qualification/v2` payloads, or opt-in
change-bound `sovite.qualification/v3` commissioning payloads, declaring
`role`, `workspace` and `hosting` (digest, revision, workspace, installation).
Trusted Ed25519 issuer entries specify one role, an expiry and, for tenant keys,
one workspace. A public key cannot serve multiple configured roles. Legacy
unscoped public keys never satisfy hosted qualification. Both signatures must
cover the same generation, effective profile, runtime fingerprint and current
hosting binding, with complete passing deployment evidence:

| Signing role | Required check names and interpretation |
|---|---|
| Platform | `runtime-identity` (hosting workload/placement identity), `network-isolation` (actual allowed/denied traffic), `recovery` (hosting lifecycle/restore) |
| Tenant | `binding-identity` (helper, model and execution-host identity), `retention` (host/provider and task-body retention), `artifact-placement` (workspace storage custody), `receipt-boundary`, `task-competence`, `recovery` (tenant-side recovery) |

The existing `runtime-identity` category is split by responsibility: the platform
retains its name for hosting identity and the tenant uses `binding-identity` for
its bindings. Receipt, recovery and competence retain their existing check names;
retention and artifact placement are explicit additional tenant categories.
Every required check must occur exactly once and pass; failed, not-run, duplicate
or incomplete evidence cannot qualify. Extra checks must pass too. Signatures
are assertions about collected evidence, not evidence collectors or attestation.

`verify_qualification` validates an individual role record; `current_qualification`
and `is_qualified` require the pair in hosted mode. The reported effective expiry
is the earlier effective deadline of the longest usable record for each role.
For V3, the effective deadline is the earliest absolute observation or issuer
deadline, if any; the signed zero record expiry is only a storage sentinel.
See [change-bound commissioning](SECURITY.md#change-bound-commissioning-opt-in)
for required observation dates, evidence provenance, explicit applicability and
mixed-version behavior. Key expiry,
not-before bounds, removal and digest revocation are checked on each verification.
Admission, worker claim/renewal and result release continue to pass through
`Platform.authorize`; receipt access and grant resume also require current
qualification. A signature of one role cannot substitute for the other, regardless
of its included check names.

Signed JSON records can be exported and imported without private keys on the
runtime. Import checks document bounds, public key id, signature, role/workspace,
validity, evidence, compiled generation/profile and current runtime binding before
storage; duplicate record ids are refused. Existing V1/V2 records retain their
original time bounds. A V3 commissioning record needs no calendar re-signing
while its bindings, issuer trust and declared observation lifetimes remain
valid. Re-signing never refreshes an absolute observation deadline. Gateway
execution, caller assertions, external worker and BYO
artifact protocols, and hosted deployment rendering remain separate work; this
contract alone does not make hosted dispatch operational.

## Portable agent workflow planning (2026-10-24)

The [portable workflow owner plan](plans/2026-10-24-portable-agent-workflows.md) records the
next work, dependencies and acceptance gates for repeatable long-running agent
sessions. It is now an active plan. SV-PW1, PW3 and parts of PW2/PW5 exist as
opt-in source; SV-PW4 and every qualification scenario remain open. See
[implementation status](#implementation-status-2026-11-07). The plan is not
evidence of a deployed capability.

## Operating modes

Sovite supports two operating modes. Both are maintained, and neither replaces
the other.

| | Standalone installation | Workspace-hosted execution owner |
| --- | --- | --- |
| Shape | One operator installs the whole platform: local Python (SQLite, synthetic inference), Docker Compose (PostgreSQL, Garage, Ollama, optional native Codex) or the Helm reference chart (PostgreSQL, Garage, Ollama, optional native harness). | One Sovite instance per Vuoro workspace, in that workspace's `vuoro-ws-*` namespace. Cloud hosts control/admission and the model gateway only. Bundled PostgreSQL, Garage, Ollama, local workers, native harnesses and Kubernetes tools are disabled. Workspace-owned hosts run the execution worker and the model helper, which connects outbound over mTLS per binding. Artifacts go to storage the workspace owns. |
| Authority | The installation's bundle, grants, qualification keys and operator. | The same Sovite bundle, grants and qualifications, plus the hosting policy envelope (`SOVITE_HOSTING_ENVELOPE`) and workspace qualification. Cloud holds no provider credentials or artifact storage. Only C0 and approved C1 work is hosted. |
| Maintained by | This repository: [README](../README.md) install paths, `scripts/local_platform.py`, `scripts/installation.py`, `compose.yaml`, `deploy/helm/sovite`, `scripts/validate_deployment.py` (run in CI), [Operations](OPERATIONS.md) and per-release candidate notes. | This repository maintains the source: hosting envelope, execution API and remote worker, helper enrollment and model gateway, explicit migrations. vuoro-cloud owns composition, enrollment and the hosted end-to-end acceptance (distribution item 9 / CL-K06, as recorded in the accepted design). Accepted design: [Sovite over vuoro-cloud](https://github.com/bayleafwalker/agentops/blob/main/docs/plans/2026-10-20-sovite-over-vuoro-cloud.md). |
| Current state | Released (0.1.25). Exercised evidence is recorded in [Release readiness](RELEASE-READINESS.md). Source tests and packaging do not qualify a deployment. | Source-only and opt-in. Hosted acceptance is held. As of 2026-11-06 there is no private Cloud-owner transport, concrete service identity, service credential mint, versioned receiver registration or end-to-end delivery qualification. |

A change to a shared owner contract must keep both modes working. The
standalone profiles also serve as the reference that hosted composition is
checked against.

## Implementation status (2026-11-07)

This table is consistent with the AgentOps full-track handoff of 2026-11-06.
**Released** means default-available in a released profile. Its live
qualification is still recorded per installation. **Source-only, disabled**
means the code is in the 0.1.25 package but is unavailable unless explicitly
composed, and it is neither deployed nor qualified. **Unreleased source on
main** means the code is merged after the `v0.1.25` tag and is in no released
package yet. **Proposed** means design
only.

| Capability | State | Owning document |
| --- | --- | --- |
| Control plane, console, durable queue, worker, bundle v1alpha2, grants, inhibits, data classes, audit chain | Released | This spec, [Operations](OPERATIONS.md) |
| Caller MCP surface, receipts, result readers, attempt lineage | Released | [API contract](API_CONTRACT.md), [Caller discovery](CALLER-DISCOVERY.md) |
| Signed qualification, export/import, enforced-mode gates | Released | [Security](SECURITY.md) |
| Local, Compose and Helm installs; explicit offline migration (schema 7) | Released | [Operations](OPERATIONS.md) |
| Tool-enabled Claude Code and Codex coordinator sessions | Development only, explicitly declared synthetic repositories | [Coordinator sessions](repository-runtime.md#development-coordinator-sessions) |
| Native answer-only Codex, Claude and OpenCode Go launchers | Released, with synthetic validation only; no live account qualification | [README](../README.md#subscription-models-and-opencode-go) |
| Vuoro owner catalog adapter (0.1.16); hosted compile/activate over the API (0.1.17) | Released, opt-in | [Vuoro integration](integrations/vuoro-private-workflow.md) |
| Remote worker execution API (`agent-http-v1`), remote worker CLI | Source-only, disabled (opt-in) | [Worker execution candidate](contracts/worker-execution-v1-candidate.md), [Remote boundary](plans/2026-10-24-worker-remote-boundary.md) |
| Execution v2 for remote workers, external fairness v2 (PRs #77, #78) | Unreleased source on main, opt-in | [Worker execution candidate](contracts/worker-execution-v1-candidate.md) |
| Schemas 8–10 (collection, program ledger, relational; dormant tables applied by migration) | Unreleased source on main. The migration on main goes to schema 10, ahead of 0.1.25's schema 7; the tables are dormant but not opt-in. | This spec; `MIGRATIONS` in `sovite/db.py` |
| Model gateway, helper enrollment, connector protocol | Source-only; the helper is development-only | [Connector protocol](CONNECTOR-PROTOCOL.md), [Gateway authority](#gateway-and-execution-authority-pr-3) |
| Hosting policy envelope | Source-only; hosted composition held | [Hosted envelope](#hosted-policy-envelope-and-qualification) |
| Repository runs API v1: runs, cancel, recovery 1.2, recovery release 1.3, repair 1.4, native activation read, candidate retention, currentness guard, repository-only worker mode | Source-only, disabled unless `SOVITE_REPOSITORY_RUNTIME_CONFIG` composes the runtime | [Repository runtime](repository-runtime.md), [Repair contract](contracts/repository-repair-v1.md), [Recovery](repository-interruption-recovery.md), [Currentness](repository-currentness.md), [Candidate retention](candidate-retention.md) |
| Native VM driver, native Responses forwarding, Go Responses | Source-only; no installed observer or qualification | [Native VM](native-vm-runtime.md), [Responses forwarding](native-responses-forwarding.md), [Go Responses](opencode-go-responses.md) |
| Resource-owner gateway v1 (named pod) and v2 (closed targets) | Source-only, uninstalled | [Resource-owner v2](contracts/resource-owner-v2.md), [Gateway service](plans/2026-10-29-resource-gateway-service.md) |
| Portable workflows SV-PW4 (enrolled hosts) and qualification scenarios | Proposed or open | [Portable workflow plan](plans/2026-10-24-portable-agent-workflows.md) |
| Outcome-settlement gateway publication proof | Proposed | [Outcome-settlement plan](plans/2026-11-06-outcome-settlement-gateway.md) |
| Hosted per-workspace distribution end to end | Held; owned by vuoro-cloud CL-K06 | [Operating modes](#operating-modes) |

This table lists capabilities, not every module added after the v0.1.25 tag. Post-tag modules that are not separate rows include `collection_owner_api.py` (#51), `work_projection.py`, `repository_cancel.py`, `recovery_cursor.py` and `census_report.py`; they are source on main and not part of the 0.1.25 release.

## Glossary

These terms are shared with Sprintctl, Vuoro and AgentOps. The definitions
differ by owner. Each Sovite term below names its owning definition, and the
cross-references name the neighbouring meaning that it does not replace.

| Term | Sovite meaning and owning definition | Not the same as |
| --- | --- | --- |
| **Lease** | An execution-owner lease on one Job attempt: a bounded `lease_until`, renewed by the worker that holds it. Defined by the [execution lease owner](plans/2026-10-23-execution-lease-owner.md) and the [remote operations requirements](contracts/worker-execution-remote-operations-requirements.md). | A Sprintctl Work lease or claim on a work item ([reservation model](https://github.com/bayleafwalker/sprintctl/blob/main/docs/protocols/reservation-model.md)). A Work reservation never grants a Sovite execution lease, and the reverse is also true. |
| **Fence** | The opaque execution fence issued with a lease. Every renew, handback, completion, model-gateway call and output publication must present the current fence. A replaced attempt's fence is refused. Defined in the [API contract](API_CONTRACT.md#remote-worker-execution-api) and the [connector protocol](CONNECTOR-PROTOCOL.md). | Resource-target publication fences, which the selected target owns ([outcome-settlement plan](plans/2026-11-06-outcome-settlement-gateway.md)). |
| **Attempt** | One execution of a Job under one lease and fence. Linked attempts record lineage but grant no artifact reuse. Defined in [Caller discovery and attempt lineage](CALLER-DISCOVERY.md#attempt-lineage-and-retry). | Sprintctl effect attempts ([effect attempts](https://github.com/bayleafwalker/sprintctl/blob/main/docs/reference/effect-attempts.md)) and Vuoro effect attempts ([composition](https://github.com/bayleafwalker/vuoro/blob/main/docs/architecture/effect-attempt-composition.md)), which record Work-side effects. |
| **Receipt** | An independent identifier that the server creates for a delegated task. It is not a bearer capability and grants no content access. Defined in [Security §3](SECURITY.md#3-caller-receipts-and-private-operator-access) and the [API contract](API_CONTRACT.md#caller-mcp-and-result-release). | Sprintctl run-invocation receipts ([contract](https://github.com/bayleafwalker/sprintctl/blob/main/docs/protocols/run-invocation-receipt.md)) and Work acceptance. A Sovite receipt never accepts Work. |
| **Qualification** | A signed record binding a configuration generation and runtime placement to evidence. It is required before dispatch in enforced mode. Defined in [Security §5](SECURITY.md#5-what-qualification-establishes) and the [hosted envelope](#hosted-policy-envelope-and-qualification). | A workspace or hosted qualification in vuoro-cloud, which is a separate and additional signature ([Sovite over vuoro-cloud](https://github.com/bayleafwalker/agentops/blob/main/docs/plans/2026-10-20-sovite-over-vuoro-cloud.md)), and AgentOps verification evidence. |

Ownership across components is recorded in AgentOps'
[operated agentic service plan](https://github.com/bayleafwalker/agentops/blob/main/docs/plans/agentops/2026-10-29-operated-agentic-service.md).
Sovite owns admitted bindings, execution attempts, leases, fences, cancellation
and execution-owner receipts. Sprintctl/Vuoro own Work and acceptance. Vuoro's
[portable execution](https://github.com/bayleafwalker/vuoro/blob/main/docs/architecture/portable-execution.md)
describes the Work-side runner boundary.

### Private operator-peer model identity

The `operator-peer` identity protocol is for an operator-owned private raw
OpenAI-compatible Chat peer, such as the local-inference llama-swap relay
managed by GitOps Nix (`modules/system/llm-inference/model-peer-proxy.py` and
`modules/system/llm-inference/config.yaml`, with workstation enrollment under
`hosts/workstation/resident-peer.nix`). Its
model binding declares the exact `/v1` HTTPS base, served model ID, artifact
SHA-256, bearer environment reference and pinned model trust reference. The
model destination must be explicitly local/private, private-boundary and (for
v1alpha2) operator-owned, with the exact peer host in its destination allowlist.
The existing grant and data-class checks apply to its full resolved context.
For example:

```yaml
adapter: openai-compatible
wire_api: chat
endpoint: https://peer.internal:8021/v1
model: worker-fast
destination: operator-peer-runtime
identity_protocol: operator-peer
digest: sha256:<exact-artifact-sha256>
tls_trust: workstation
api_key_env: MODEL_WORKSTATION_TOKEN
```

The raw worker uses the pinned PEM as its complete TLS trust store and ignores
ambient proxy settings. Before each inference it reads the fixed `/v1/models`
catalog, requiring unique exact model IDs and the expected
`artifact_sha256` and `identity_assurance=operator-configured`. Every successful
chat response must contain one matching `X-Model-Artifact-Sha256` and one
`X-Model-Identity-Assurance: operator-configured`, plus the exact response model
ID. The adapter verifies these before interpreting an answer or performing a
requested tool action, including on later turns. Mismatch refuses the result.
This protocol applies to the bounded `tool-agent` Chat path. Native CLI and
external harnesses require a separate response-verification contract before
using this identity protocol; existing legacy bindings retain their behavior.

Development result metadata identifies the peer assurance as
`operator-configured` and immutable weight verification as false. The relay's
configured digest is an operator declaration, even when its catalog and
response headers agree. Generic API digests still cannot authorize enforced
execution.

Enforced `operator-peer` execution requires an independently authenticated
owner runtime witness, in addition to the deployment qualification. The
injected `OperatorPeerWitnessResolver` is a private worker composition
capability of `AdapterRunner` (the Worker already accepts an explicit runner).
The default worker has no such resolver and refuses this protocol in enforced
mode before any prompt. A trusted resolver must obtain current owner evidence
for the actual running container/engine image, the model alias-to-artifact
route, the read-only artifact's verified content digest and the serving runtime
identity/epoch. It returns a `sovite.operator-peer-witness/v1` document with the
exact job, grant, generation, input/context classes, compute/destination,
endpoint, model identity, artifact digest, TLS anchor byte digest and worker
fence digest. The witness includes its owner/runtime identity, runtime image
and configuration digests, evidence digest, observation and expiry timestamps
(at most 120 seconds apart). The witness is checked before sending each prompt
and again before accepting its response. A changed runtime epoch, image,
configuration or TLS pin during the job refuses continuation. Successful
private artifact metadata records owner-attested runtime assurance; the worker
itself has not read the weights file.

The local-inference owner and GitOps Nix deployment must supply the actual
independent witness implementation and its qualification. An owner-side
observer with narrowly scoped access to the running engine/container and
read-only model mount can verify actual image identity, mount identity and file
bytes, then authenticate those observations to the worker through an enrolled
read-only owner interface. The observer must bind the active relay/alias route
and issue a new runtime epoch on any relevant serving change. The relay remains
an unprivileged configured-identity bridge; its bearer and TLS key authorize
only its existing inference routes. An independent witness must never be
implemented by trusting the relay's static environment, sharing the observer's
credential with the relay, or mounting the host Docker socket into the relay or
worker. The owner adapter and continuous runtime-identity evidence require
separate operational qualification before enabling an enforced binding.

#### Independent signed witness transport and host reader

The optional private worker composition reads an explicitly set
`SOVITE_OPERATOR_PEER_WITNESS_CONFIG` file. Omit the variable to retain the
existing unavailable enforced-witness behavior. The JSON file contains only
credential references, the independent owner identity and exact HTTPS origin:

```json
{
  "schema_version": "sovite.operator-peer-witness-client/v1",
  "origin": "https://witness-peer.internal:8445",
  "client_id": "private-worker",
  "owner_id": "workstation-witness-owner",
  "token_file": "/owner-witness/token",
  "ca_file": "/owner-witness/ca.pem",
  "signing_public_key_file": "/owner-witness/owner-ed25519.pem"
}
```

This listener and its credential are independent of the model relay. The
worker's `SignedWitnessResolver` requests `POST
/internal/operator-peer/v1/witness` over pinned TLS 1.3, using a fresh random
nonce, scoped bearer reference and exact resolved binding. It validates a
canonical Ed25519-signed reply against the enrolled owner public key, client,
request digest, nonce, current Job authorization observation, runtime witness
and expiry. Only the closed `sovite.operator-peer-witness/v1` document enters
the adapter. The resolver ignores ambient proxy/CA configuration. Missing,
malformed, replayed or unverifiable evidence refuses execution.

`WitnessOwner` composes a dedicated signing key, enrolled client token digests,
exact static route/class/generation scopes, a current Job owner reader and an
independent host observer. The network listener accepts only the fixed
TLS route and bounded reference-only JSON. It checks the exact enrollment and
Job authorization before and after the host read, and signs only while both
observations remain current. A single expensive host read is admitted at a
time. The existing `SoviteJobScopeAuthorizer` implementation runs at the actual
trusted Job owner: it checks the exact worker workload/instance/fence, active
Job, grant/qualification, class, placement and resolved peer binding under the
owner lock. It returns a short-lived authorization observation containing the
binding digest. A workstation-based TLS witness listener can compose the
`RemoteScopeAuthorizer` to obtain this observation without control database
credentials. Remote transport and per-workload owner enrollment still require
operational qualification.

Set `SOVITE_OPERATOR_PEER_SCOPE_CONFIG` only on the private Sovite control API
with actual Job authority. Omit it to leave the route unavailable. Hosted
installations refuse the setting. The configured JSON document uses schema
`sovite.operator-peer-job-scope-owner/v1` and contains `owner_id` and an
`enrollments` array. Each enrollment has `client_id` (matching the signed
witness client ID), `workload_id`, `token_sha256` (the dedicated Job-scope bearer
SHA-256 in lowercase hex), `relay_token_sha256`, `witness_token_sha256`, and
`scopes`. The latter contains exact static witness bindings for the permitted
classes, grant, generation, compute placement, model identity, destination,
endpoint, artifact digest and TLS pin. It excludes only the dynamic `job_id`
and `fence_sha256` fields, which are checked against the actual owner Job and
lease on every request. Provision three distinct credentials and verify the
fingerprints against their actual credential owners. The API rejects reuse
with the known general API, native permit, execution and collection credentials,
any enrolled relay or signed-witness credentials, and other scope credentials.

The witness listener uses the separately provisioned Job-scope credential and
an enrolled owner CA. Load the client profile with
`RemoteScopeAuthorizer.from_file(path)` and pass the result to `WitnessOwner`
as its `authorizer`. The client profile is a closed JSON document containing:

```json
{
  "schema_version": "sovite.operator-peer-job-scope-client/v1",
  "origin": "https://control-owner.internal:8443",
  "owner_id": "private-job-owner",
  "client_id": "private-worker",
  "workload_id": "worker",
  "token_file": "/job-scope/token",
  "ca_file": "/job-scope/ca.pem",
  "relay_token_sha256": "<64 lowercase hex characters>"
}
```

The resolver verifies the actual witness enrollment's client, workload and
scope before requesting `POST /internal/operator-peer/v1/job-scope` over pinned
TLS 1.3. Requests contain only an exact binding, fresh nonce and client/workload
references. The owner returns the closed authorization observation, bound to
the request digest, nonce, client/workload and enrolled owner ID. The resolver
requires fresh timestamps and exact response identity, refuses redirects and
ambient proxy settings, and returns unavailable on any denial or transport
failure. Neither the worker nor the inference relay receives this credential;
the route provides no task, result, lease renewal or effect operation. The
private deployment needs an authenticated TLS listener whose ASGI request
scheme correctly reflects the enrolled TLS boundary, synchronized clocks and
an exact network route to the owner. The control API credential enrollment is
explicit and loaded at process composition; changes use the owner's reviewed
configuration and restart procedure. Do not mount the control database
credential on the witness host or accept a caller's asserted currentness as evidence.

The host-side `HostModelObserver` is tailored to the installed llama-swap
Docker/GGUF lane. It requires the already-ready enrolled router alias from
`GET /running`, its expanded command and loopback proxy port, pinned service
invocations and router/relay configuration hashes. It compares the actual
running container ID, pinned image ID and manifest reference, process arguments,
process executable content digest, kernel process start identity, read-only
model bind mount and exact loopback port. Its full file read walks every path
component without following symlinks, verifies the expected bytes and digest,
and confirms the same device/inode/size/mode/timestamps before and afterward.
The current engine must have that exact inode mapped read-only. On Btrfs,
`/proc/PID/maps` may report a different device from the subvolume's file stat.
The host helper resolves the kernel-owned `/proc/PID/map_files/<range>` object
and compares its device and inode in that case. Permission failure refuses the
witness. This operation may require `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`
in the initial user namespace in addition to the applicable process access
checks. The displayed mapping pathname is never used as identity evidence. The model,
process, router, relay and mount evidence are checked again after hashing and
bound into a stable runtime epoch. The observer publishes only bounded digests
and opaque runtime identifiers. An unloaded model, changed alias, process,
mount, artifact or runtime epoch refuses observation. It never starts an engine.

For this owner-side read, `UnixHostObserver` communicates with the separate
`python -m sovite.model_peer_host_ipc <trusted-profile.json>` helper. The helper
accepts only an inherited systemd Unix socket and the enrolled local caller UID;
both peers check kernel `SO_PEERCRED`. The profile declares the exact model alias,
container name, pinned image reference and image ID, expected engine executable
path and content SHA-256, model root/file/size/digest, peer HTTPS endpoint and CA
byte digest, router executable/configuration path and digest, relay executable/
script path and digest, listen host and its public TLS credential file. The
helper config has `schema_version: sovite.operator-peer-host-helper/v1`,
`profile`, `allowed_uid`, `docker`, and `systemctl`. The latter two are fixed
owner-approved absolute command paths. Socket activation must be explicit, with
a protected filesystem socket and exact service UID. The network TLS witness
listener can run without Docker socket or privileged procfs/file authority.
The host helper requires appropriately scoped host-owner read authority; a
Docker-capable helper belongs inside that trusted boundary and must be kept
separate from the inference relay and worker. The worker trusts the independent
TLS listener and Ed25519 key, not the host socket directly.

Commissioning requires narrowly scoped host-owner observation of the engine
mapping and relay configuration, an independently approved engine executable
digest, independent signer/TLS enrollment and authenticated cross-host Job
owner reads. An opportunistic lane that unloads when idle needs an
owner-qualified way to arrange readiness before protected inference. Full
hashing on every witness has no cached shortcut in this implementation. Hash
latency, lease renewal, contention and cache/immutability semantics require
performance qualification before production use.

#### Standalone owner service and immutable package entrypoints

The package exposes `sovite-operator-peer-host-helper` and
`sovite-operator-peer-witness-owner`. The former runs the existing root-owned,
Unix-socket-activated host observer. The latter requires one absolute launcher
configuration file and a nonroot service identity. Its closed
`sovite.operator-peer-witness-owner-launcher/v1` document contains `owner_id`,
`listen_host` (a private IPv4 address), `listen_port`, `allowed_client_cidr`
(one exact private IPv4 /32), `host_socket`, `enrollment` (`client_id`,
`workload_id`, `token_sha256`, and static `scopes`), and `job_owner` (`origin`,
`owner_id`, `relay_token_sha256`). The enrollment is the witness worker's
credential fingerprint and exact binding scope. The Job scope bearer is
separately provisioned to the owner listener. The launcher obtains only these
fixed credential filenames from the service credential directory:

| Credential | Purpose |
| --- | --- |
| `tls.crt`, `tls.key` | Independent listener certificate with the exact bind IP SAN and its private key |
| `owner-signing.key` | Independent Ed25519 witness signing key |
| `job-scope-token` | Dedicated scoped cross-host Job-owner bearer |
| `job-owner-ca.pem` | Enrolled pinned Job owner CA |
| `relay-tls.crt` | Public model relay certificate for exact scope and independent-key checks |

It checks that the witness signer, listener TLS certificate and model relay
certificate have distinct public keys. It accepts direct TLS 1.3 requests from
only the enrolled actual socket source address, without forwarded-header trust,
and constructs the existing `RemoteScopeAuthorizer` and `UnixHostObserver` with
expected peer UID 0. Package installation alone does not enroll or start either
service. The root helper and unprivileged listener need separate service units;
only the listener loads the signing, Job scope and TLS credentials.

For immutable distribution interpreters, `HostProfile.relay_kernel_executable`
can name the independently pinned kernel `/proc/PID/exe` path while the existing
`relay_executable` names the invocation's exact `argv[0]`. Both are checked;
omitting the kernel field preserves the prior identical-path requirement.
This supports a pinned distribution interpreter symlink without accepting
symlink traversal in the model artifact or configuration reader.

For a split GGUF whose primary filename is `<name>-00001-of-NNNNN.gguf`,
`HostProfile.companion_artifacts` supplies the exact remaining filenames in
split order, each with a byte `size` and lowercase SHA-256 `sha256`.
The host helper refuses an incomplete roster, a companion on a single-file
profile, more than 16 splits or more than 100 GiB total. It opens every file
without following symlinks, requires read-only mappings of every pinned inode
in the same engine process, hashes all bytes within one existing observation
deadline, and rechecks the complete runtime epoch and file identities before
signing. A single-file profile keeps its previous observation shape.
The existing v1 public witness binding still names the primary digest; the
signed runtime configuration digest commits to the complete installed split
roster and the epoch digest commits to all mapped file identities. Review the
root-owned complete profile as part of qualification. A separately versioned
binding would be required for remote clients to select and verify a companion
roster directly.
