---
doc_id: sovite-provider-replacement-assessment-2026-12-08
title: A smaller Sovite — provider replacement and ownership assessment
purpose: proposal
lifecycle: proposed
effective: 2026-12-08
subjects: [execution, authority, identity, provisioning, ownership]
---

# A smaller Sovite

Status: proposed architecture decision, not implementation or commissioning.
Source baseline: [main 2e2bf52c945819cd8fd710af58c8e22398239c57](https://github.com/bayleafwalker/sovite/tree/2e2bf52c945819cd8fd710af58c8e22398239c57).
[PR #90](https://github.com/bayleafwalker/sovite/pull/90), observed head
`f979e652f5bd37a39639e94fc669d5b941dbf5b4`, is a separate proposed configuration delta, not assumed landed.
No deployment, live observation, private credentials, provider provisioning,
code changes or integration tests are part of this assessment.

## Decision

Change the product boundary from "operate the complete mixed agent platform"
to "own the local admission, execution ownership, information placement and
release invariants; buy or reuse the mechanisms that implement everything else."
The product thesis in [PLATFORM-SPEC](../PLATFORM-SPEC.md#product-decision)
already anticipates subtraction after use. This is a proposal to exercise
that option, not to rewrite that specification as if the decision were accepted.

Retain one small owner of execution authorization and publication eligibility.
It is not an identity provider, infrastructure controller, generic agent
harness, quota/accounting platform, or Work acceptance service.
An operator may still install an all-in-one reference profile, but it must
be a composition of interchangeable mechanisms, not an independent fork
of their lifecycle logic.

Do not confuse a smaller source tree with weaker enforcement. If a private
execution mechanism cannot be substituted without violating placement,
current authority or recoverability, keep it as a separately qualified adapter.
The managed-cloud alternative is eligible only for a specifically permitted
data class and destination; it does not replace a LAN-only inference route.

## Evidence and counting method

All 80 direct `sovite/*.py` files were read at the pinned main SHA and counted
as physical lines (including blanks/comments; trailing newline excluded).
The result is **26,414 direct-module lines**. Generated SDKs, nested connector/
gateway modules, UI, config, migrations outside these files, packaging and tests
are excluded. Counts are mutually exclusive inventory groups, not estimates
of removable code; mixed files are assigned once to their primary group.
The cited definitions and dependencies were inspected; this is not a complete
call-graph proof or a live-use census. See the appendix for reproducibility.

## Ownership ledger

| Area (direct-module physical lines) | Decision | External mechanism / owner | Boundary retained and adoption risk |
| --- | --- | --- | --- |
| Bundle/generation (1,408) | Adapt | Git, Flux/Helm, provider-native Terraform | Retain canonical resolved binding, local ceilings, immutable digest, activation and observation distinction. Delegate resource creation/diff; upstream defaults and mutable version aliases cannot become authority. |
| Control identity (1,717) | Delegate authentication; retain authorization | Existing installation issuer (e.g. Authentik), workload federation and secret delivery (OpenBao) | Retain issuer+subject mapping, role/scope policy and actor attribution. A vendor workspace identity does not itself authorize local execution. Mixed API modules are not wholly removable. |
| Execution lifecycle (6,317) | Adapt; retain minimal owner | Existing harness/services, managed sessions where allowed, Kubernetes/VM execution | Retain one attempt/fence, current authorization, fixed execution deadline, cancellation intent vs observed stop, uncertain-effect reconciliation. Delegate scheduling/runtime mechanics only if their receipts and recovery preserve these semantics; never assume a provider session is a local lease. |
| Qualification (857) | Retain verifier; delegate evidence collection | AgentOps/customer verification and issuer; platform/tenant signing owners | Current signed evidence is applicable to exact generation, runtime placement, profile and trust. Provider health or attestation alone is not local eligibility. Move fixture-specific evaluation out of runtime package where practicable. |
| Grants, inhibits, result release (1,679) | Retain | Owner policy, external enforcement points and resource owners | Admission/release remain independent current decisions. Model/tool reachability, external identity and completed execution are insufficient. Keep local classified output policy and current grant checks, including inhibits surviving activation. |
| Shared DB/audit (721) | Adapt | Existing PostgreSQL, external append-only evidence archive/telemetry | Retain transactional owner transitions and evidence identity; delegate durable storage/archiving. External logging is not a substitute for atomic owner evidence. Audit must distinguish authenticated principal from role and decision from outcome. |
| Artifact backend (72) | Delegate bytes; retain binding | Existing private S3 or filesystem, Workspace for independently admitted exported candidates | Keep content hash, owner-controlled retention, classification and release binding. A storage URL, provider file ID or receipt grants no content access. |
| Work projection (1,374) | Adapt/eliminate duplicate Work/accounting state | Sprintctl/Vuoro own Work and acceptance; explicitly selected budget/accounting owner | Keep bounded owner-supplied correlation and currentness evidence; remove local reimplementation of external owner semantics only after unresolved obligations remain representable. No blanket deletion of this mixed group. |
| Repository sessions/runtime (6,397) | Delegate execution mechanics; retain required boundary adapter | Native harness, dedicated isolated executor, Git and Workspace | Keep exact source/candidate identity, constrained workspace, release/export and uncertainty recovery. Provider sandbox is not proof of private placement or stopped effects; preserve the native private path until equivalent evidence exists. |
| Resource gateway (2,025) | Adapt / relocate | Resource owner and target-native conditional-write/effect journal | Retain locally mediated authority and closed operations, but target owns its credential, effects, idempotence and evidence. Do not recreate arbitrary target transaction semantics in Sovite. |
| Program/collection accounting (3,410) | Eliminate as product responsibility; migrate safeguards | Explicit external accounting/obligation owner (not assumed to exist yet); Vuoro composition for owner references | Preserve obligations and uncertain effect holds; absence of a commissioned external owner means no admission for that profile. No reduction to bare provider usage metrics. |
| CLI/entry points (437) | Adapt | Existing GitOps and native operator tools | Keep thin contract client and reference install ergonomics; eliminate duplicate lifecycle operations once their replacement is proven. |

### What actually exists today

- [policy.py](../../sovite/policy.py) validates a full reference graph and
  resolves recipes; [hosting.py](../../sovite/hosting.py#L105-L177) folds in
  the hosting envelope. This is a useful local binding compiler, not an
  infrastructure resource controller. PR #90's offline comparison is not
  an observation of installation effects.
- [api.py](../../sovite/api.py#L97-L108) derives operator/author/activator
  identity from role-wide tokens. Caller tokens are named; not every identity
  is role-only. The browser session path at lines 239–259 also depends on
  token configuration. A federated actor must survive into the service audit,
  not just the ingress header.
- [service.py](../../sovite/service.py#L145-L214) decides current grant
  eligibility; [authority.py](../../sovite/authority.py#L41-L123) handles
  model-gateway execution context. [lease_service.py](../../sovite/lease_service.py)
  is the execution owner, with reserve/start/renew/finish and recovery.
  [remote_journal.py](../../sovite/remote_journal.py) explicitly records one
  unresolved operation; its own header rejects local authority. These are
  distinguishable from Work reservations as specified in the
  [lease-owner plan](2026-10-23-execution-lease-owner.md).
- [qualification.py](../../sovite/qualification.py#L68-L111) checks named
  commissioning evidence; the existing [commissioning plan](2026-11-15-commissioning-qualification.md)
  already binds applicability to generation/runtime and observation deadlines.
  The proposed lifecycle runbook is not a replacement for this coded check set.
  Cross-work state scope, release under withdrawal and independent Work
  acceptance need explicit versioned evidence before claiming they are required.
- [results.py](../../sovite/results.py#L126-L194) separates receipt projection,
  private artifact read and current authorized return. Moving artifact bytes to a
  provider does not remove this decision.
- [db.py](../../sovite/db.py#L691-L721) owns the lock and chained audit append.
  Keep transactional audit for owner decisions; send observability elsewhere.
- [repository_runs.py](../../sovite/repository_runs.py) describes an opt-in
  integration seam; [repository_native_runtime.py](../../sovite/repository_native_runtime.py)
  expressly leaves commands/files to the VM. [repository_candidate_retention.py](../../sovite/repository_candidate_retention.py)
  treats Workspace as owner of exported artifacts/membership. This is evidence
  for separating the executor adapter, not evidence that private native execution
  is replaceable today.
- The [outcome-settlement plan](2026-11-06-outcome-settlement-gateway.md)
  already assigns publication, fence and effect journal to the resource target
  and Work acceptance to Sprintctl. Retain that assignment rather than move all
  target-side policy into the execution owner.

## Three independent questions, three owner records

[PLATFORM-SPEC: Vuoro relationship](../PLATFORM-SPEC.md#vuoro-relationship)
and its glossary settle Work ownership already. Do not introduce a new
Sovite acceptance table. The first question has no honest single scalar row
today: current permission depends on multiple mutable facts. That is intentional.
Define one logical decision record, generated from a coherent owner observation,
not a second source of truth.

| Question | Present source of truth | Proposed record / owner |
| --- | --- | --- |
| Which authority is applicable now? | Active binding plus current GrantState/BindingState, qualification and execution ownership where applicable | An attributable decision envelope by Sovite, recording the exact admitted scope, active revision, qualification/inhibit state references and decision time. For execution use current `WorkerExecutionLease` plus the decision; for release evaluate anew. No stored allow is a reusable live grant. |
| Which state belongs to this work? | `Job` and its execution lease/fenced attempt, immutable resolved recipe, private artifact reference | Execution owner Job/attempt manifest; work revision and request correlation supplied by the actual Work owner. Provider session ID is a locator scoped to that attempt, not Work identity. State outside the execution owner must be explicitly scoped and exported when resumability is required. |
| Which result was accepted? | Sprintctl/Vuoro Work owner, not `Job.status` or a receipt | Owner settlement/acceptance record for the exact Work revision and accepted evidence digest. Store read-only reference/projection in Sovite if useful; the Work owner alone can change disposition. |

Disambiguate three notions: execution complete, content currently releasable,
and Work accepted. They may legitimately disagree. Historical accepted evidence
must remain interpretable after later inhibition or provider replacement; this
does not create present permission to re-read private content.

### Verification oracles (proposed, not executed)

Use disposable fixtures and the existing owner interfaces; do not claim live
qualification from passing unit tests. The tests establish independent
responsibilities rather than attempt to reproduce a particular intrusion.

| Fixture | Independent expected observations |
| --- | --- |
| Infrastructure reconciliation succeeds; binding activation has not occurred | Deployment observation positive; local admission remains unavailable for the proposed revision. |
| Activation succeeds before commissioning | Active revision matches; enforced qualification missing; no new eligible execution. |
| Recommissioned revision, same declared work, separate owner requests | Distinct Job/attempt identities and separate state scopes, with correct correlation retained through provider replacement. |
| Grant withdrawn while an attempt has observed completion | Current release decision refuses; the completed attempt/evidence remains historically recorded; no claim that cancellation proves stop. |
| Provider reports successful completion and its private artifact was retained | Result may be independently eligible for release, but Work remains unaccepted until owner settlement; result owner can reject or return the work. |
| Work owner accepts exact evidence, then evaluator/provider changes | Original acceptance still verifiable against historical evidence and policy; no live eligibility inherited by the new binding. |
| Lost provider response with unknown effect disposition | Attempt remains unresolved, no automatic duplicate effect; owner and target reconciliation required before reopening. |
| Provider replaced after an evidenced checkpoint | A new attempt consumes owner-approved portable state, same Work identity, new attempt and runtime binding. Acceptance cannot depend on the prior provider session being online. |

For this proposal, source evidence and test design are the deliverable. Run
the tests during individual implementation/commissioning changes. The owner
of each record must inspect the retained artifacts and applicability.

## External managed agent: reference, not a second copy

Anthropic's [3 December Terraform beta](https://claude.com/changelog/manage-claude-platform-with-terraform)
covers provisioning of workspaces, service accounts, federation rules and
managed agent resources. The [deployment resource](https://registry.terraform.io/providers/anthropics/anthropic/latest/docs/resources/beta_deployment)
supports a concrete version; [session creation](https://platform.claude.com/docs/en/managed-agents/sessions)
supports version pinning. This is a useful proof candidate for permitted public
work, not a mandate to use it for restricted work.

An external agent reference belongs in the resolved generation as an immutable
descriptor: provider type, account/workspace, agent ID, **exact** version,
environment/configuration identity (or independently observed fingerprint),
selected execution adapter version, class/destination binding and output contract.
Persist minimal nonsecret metadata and digest, case-specific evidence locators
and a durable operator-owned portable source/export when rights and classification
allow. Never make a mutable provider alias the entire generation. Don't duplicate
every provider resource schema into Sovite; provider-native IaC owns that schema.

Proposed lifecycle:
1. Provision the explicitly reviewed external resources in the provider-owned
   IaC path; capture concrete resolved identities and version.
2. Produce a minimal proposed descriptor, review scope/destination changes,
   cost of activation and evidence applicability. It is not activation authority.
3. Compile the local binding with that exact reference. Activation uses the
   separately reviewed baseline and change disposition, followed by qualification.
4. Each admission binds the concrete provider session/attempt to the local scope.
   If observed agent/environment configuration differs, hold eligibility until
   reconciled. Upstream version bump is a new proposed generation; old jobs
   never silently inherit it. Missing/retired version means unavailable.
5. Export work checkpoints/receipts/evidence through the allowed destinations,
   and independently assess release and Work acceptance. Provider completion
   and provider billing are observations, not settlement.

Version pinning alone does not freeze session configuration: Anthropic documents
[session-local tool/MCP updates and creation-time overrides](https://platform.claude.com/docs/en/managed-agents/session-operations).
Qualify the actual resolved session contract and destination; changes that alter
authority require renewed local review/qualification. Do not use unattended
provider deployment schedules to bypass work-owner admission; only use schedules
as proposed work or within an explicitly delegated, independently bounded scope.

The provider [documents Terraform state/plan sensitivity](https://registry.terraform.io/providers/anthropics/anthropic/latest/docs):
prompts, tools, memory and inline skills can be present. Use a separate
classification-appropriate state boundary; no private prompt, credential,
artifact or Work state enters a public provider's Terraform state.
Managed Agents' documented data handling does not establish eligibility
for Sovite's restricted/private-inference classes.

## Authentication decision before any spike

Recommend delegating authentication to the installation's existing identity
issuer, not constructing an issuer or relying on the execution vendor's
organization as the local trust root. Authentik is a candidate for human/control
identity in the operator's estate; OpenBao supplies appropriate secret delivery,
not by assumption the issuer for every identity. Existing workload/connector
identity is a separate boundary, not wholesale replaced by a browser login.

Proposed proof slice, after architecture approval:
- Control API is a relying party using a maintained verifier; exact configured
  issuer, audience and validated subject, role and scope mapped by local policy.
  Distinguish stable issuer+subject, role, credential type and request correlation.
  Preserve separation of author/activator/consumer including in audit.
- Legacy shared tokens are a deliberate, time-limited compatibility profile,
  never sufficient for claiming individual attribution or independent review.
  Preserve named caller and worker identity behavior. Map the browser session
  path and CLI invocation explicitly; review rollback and migration.
- Test authenticated distinct actors, absent/expired/incorrectly scoped
  identity, refused role, issuer/subject change and attributed decisions with
  real fixture issuer keys. Test local policy and role checks separately from
  issuer authentication. Do not use unsigned identity headers as credentials.
- Do not alter remote worker, helper, or hosted qualification contracts in this
  slice. No live issuer or private credentials needed for source tests.

This is a separate implementation PR, not part of PR #90 or this documentation
PR. A green source suite would not itself commission the issuer or authorize
deployment.

## Deletion order and decision gates

**First deletion target: the dormant program-ledger admission/storage
experiment as a product responsibility.** Do not delete its uncertainty
preservation hooks prematurely.

[program_ledger.py](../../sovite/program_ledger.py#L1-L15) explicitly refuses
admission because trusted census/authority is absent;
[program_ledger_core.py](../../sovite/program_ledger_core.py) describes private
transaction-test algorithms, not a production verifier.
The program/collection group totals 3,410 lines and Work projection group
1,374. These totals are investigation surfaces, not claimed savings.
[lease_service.py](../../sovite/lease_service.py#L1344-L1352) imports projection
and unknown-obligation handling, and [db.py](../../sovite/db.py#L318-L319)
installs the schema. [api.py](../../sovite/api.py#L150-L152) conditionally installs
collection routes. Thus "dormant" does not mean dead code; removing the
module now would remove lifecycle safeguards and break compatibility.

1. Freeze expansion of this feature. Obtain authoritative deployment/consumer
   inventory and persisted-row/unknown-obligation census from each owner, not
   merely test discovery or an empty dev database. Classify admission paths,
   recovery paths, projections, schema and historical evidence.
2. If no commissioned admission exists, retire its admission experiment and
   fixtures not needed for compatibility; preserve read/hold/uncertainty
   handling and historical rows with a versioned migration/export. If live
   obligations exist, first elect a concrete external owner with equivalent
   durable disposition semantics. If no owner can be established, hold affected
   admission and keep conservative compatibility handling.
3. Replace embedded accounting semantics in the generic lease owner with an
   explicitly injected owner contract after mapping all existing transitions.
   Demonstrate no lost unknown obligations on interruption/recovery and no
   transfer of Work acceptance. Only then remove unused schema/logic in a
   separately reviewed migration. Rollback requires restoring compatible code
   and retained records without auto-opening execution.
4. Next extract repository executor-specific mechanics behind the existing
   execution contracts. The 6,397-line group is the largest domain-specific
   target; measure interchangeable public and private adapters independently.
   Require useful checkpoint/resume, source and candidate fidelity, isolated
   placement, stop/unknown-effect behavior and owner acceptance; only delete
   redundant mechanisms after a qualified replacement proves these guarantees.
5. Retire duplicate legacy setup/provisioning and identity mechanics as
   external replacements become accepted. Keep stable projections and migration
   paths for consumers. No speculative provider-specific controller.

### Acceptance for the architecture decision

This document proposes ownership and deletion candidates, not an agreed
migration. Review and accept/reject each item explicitly. Before feature work,
select one public-class reference provider and one private reference executor,
review the identity issuer choice and obtain the missing usage/state inventory.
Then open separately bounded changes, each with owner, exact contracts,
replacement evidence, removal diff and rollback. A successful integration that
only adds a provider adapter while leaving the duplicated mechanism enabled
forever does not satisfy this decision.

No merge, deployment, live signing, schema change, OIDC implementation, new
acceptance authority or provider provisioning is authorized by landing this
document. The architecture outcome is allowed to be a smaller Sovite.

## Appendix: reproducible inventory

At the pinned source, use `git ls-files 'sovite/*.py'` and retain only files
whose parent is exactly `sovite/`; count physical lines (e.g. `wc -l` on each).
Every direct module is assigned once below. Nested/generated code and tests
are not counted. Individual review paths are above.

| Group | Lines | Files (under sovite/) |
| --- | ---: | --- |
| bundle-generation | 1,408 | `policy.py`, `hosting.py`, `workflows.py`, `discovery.py`, `flow.py` |
| control-identity | 1,717 | `api.py`, `setup_api.py`, `settings.py`, `control_client.py`, `helper_admin_api.py` |
| execution-lifecycle | 6,317 | `worker.py`, `lease_service.py`, `remote_execution.py`, `remote_journal.py`, `execution_api.py`, `execution_client.py`, `remote_worker_cli.py`, `remote_worker_health.py`, `runtime_boundary.py`, `attempts.py`, `adapters.py`, `harness_api.py`, `model_gateway_client.py` |
| qualification | 857 | `qualification.py`, `local_evaluation.py` |
| grant-release | 1,679 | `service.py`, `authority.py`, `authority_api.py`, `results.py`, `output_contracts.py` |
| shared-db-audit | 721 | `db.py` |
| artifact | 72 | `storage.py` |
| work-projection | 1,374 | `work_projection.py`, `vuoro_adapter.py` |
| repository-session | 6,397 | `repository_runs.py`, `repository_sessions.py`, `repository_runtime.py`, `repository_cancel.py`, `repository_candidate_export.py`, `repository_candidate_retention.py`, `repository_currentness.py`, `repository_native_activation.py`, `repository_native_git.py`, `repository_native_inference.py`, `repository_native_isolation.py`, `repository_native_isolation_child.py`, `repository_native_recovery.py`, `repository_native_runtime.py`, `repository_native_vm.py`, `repository_recovery.py`, `repository_recovery_release.py`, `repository_repairs.py`, `patch_draft.py`, `recovery_cursor.py` |
| resource-gateway | 2,025 | `resource_owner_v2.py`, `resource_gateway_service.py`, `resource_gateway_store.py`, `resource_gateway_cli.py`, `resource_gateway_read.py`, `resource_gateway_v2.py`, `resource_gateway_v2_cli.py`, `resource_owner_api.py`, `resource_schema.py`, `resource_target_catalog.py`, `resource_target_executors.py` |
| program-collection | 3,410 | `program_ledger.py`, `collection_owner.py`, `census_report.py`, `collection_evidence_contract.py`, `collection_identity.py`, `collection_owner_api.py`, `collection_schema.py`, `collection_transaction.py`, `program_accounting.py`, `program_ledger_core.py`, `program_ledger_schema.py`, `program_relational_schema.py` |
| cli | 437 | `cli.py`, `__init__.py`, `__main__.py` |
| Total | 26,414 | 80 files |
