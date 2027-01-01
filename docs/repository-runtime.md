# Installed repository execution composition

`SOVITE_REPOSITORY_RUNTIME_CONFIG` opts the API and database-backed worker into
one protected host composition. Without it, or if it cannot be composed,
repository launch remains unavailable. Other worker profiles continue normally.
The API's embedded worker uses the same lifecycle executor as its repository
owner and candidate exporter; a standalone `sovite worker` builds the same
composition from its installed configuration.

The fixed builtin [native VM driver](native-vm-runtime.md) is source-only and
remains unavailable without an installed independent Cloud observer and current
signed qualification of the exact VM, image, native/helper closures, provider
accounting, and process controls. Source or configuration does not establish
those facts. Actual automatic provider allocation/reclamation and commissioning
remain separate work. The existing model helper is explicitly development-only;
this composition does not promote it.

The file is host-owner configuration, not a grant database or an API request.
The file and every parent must have canonical paths without symbolic links.
The file must be a private regular file owned by root or the service UID, with
one hard link and a protected parent. Install updates by atomic replacement,
retaining those ownership and permission constraints. Candidate code must run
outside this host UID and must not receive these files, the protected state,
credentials, or control-plane access.

The closed top-level JSON object has these five required fields and one optional repair policy:

| Field | Meaning |
| --- | --- |
| `schema_version` | `sovite-repository-runtime/v1` |
| `state_root` | Absolute private directory for protected repository records and receipts |
| `bindings` | Nonempty array of exact `RepositoryRunBinding` objects from `sovite/repository_runs.py` |
| `driver` | Fixed builtin `sovite.repository_native_vm.create_driver` configuration |
| `retention` | `null`, or the fixed Workspace transport configuration below |
| `repair` (optional) | Absent/null keeps repair disabled; otherwise the exact bounded policy below |

There is no configurable module import or executable plugin. If the builtin
VM driver is not installed, the composition stays unavailable. The driver owns
its `execution_profile()` provider. Setting profile booleans in the installed
JSON does not qualify a host and is rejected. A composed runtime still needs
the driver's current qualification to match the binding before launch.

Each binding narrows an existing platform grant for one exact
`(workspace_id, repository_id, principal_id)` tuple. Binding IDs and tuples must
be unique. Allowed areas must be valid session paths in sorted order without
duplicates. Every resolver call rereads the protected file and rechecks the
current platform grant, caller, input class, generation, operational inhibition,
and platform qualification. An execution packet is reconstructed from the
exact admitted job and current started lease, fence, attempt, generation, and
deadline.

The optional driver `for_attempt(context)` hook receives a frozen, protected
`RepositoryAttemptContext` constructed from the actual started owner lease.
It includes detached copies of the current model and, for model-gateway jobs,
the validated transient execution capability and owner context. Its deadline
cannot exceed the started lease deadline. These values stay on the protected
supervisor; they are never guest or tool-process input. Ordinary five-argument
executor callbacks retain their existing interface.

No lookup selects a binding's newest attempt. Candidate export binds
its repository manager to the exact durable packet of the requested candidate,
so a concurrent sibling attempt cannot replace it.

Binding edits take effect at the next owner check. Changing the driver,
protected state path, retention configuration, or repair policy disables an existing resolver
until the process is recomposed. Enabling or changing the runtime configuration
path also changes the platform deployment fingerprint and requires matching
platform qualification. Driver qualification separately covers the actual VM,
credential and network boundaries; source configuration is not that evidence.

For retention, install the pinned `retention` extra and use this closed shape:

```json
{
  "root": "/var/lib/sovite/repository-publications",
  "profile_path": "/etc/sovite/workspace-profile.json",
  "credential_file": "/run/credentials/sovite/workspace-token",
  "target": {
    "endpoint": "https://workspace.example.invalid",
    "workspace_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
    "destination": "workspace-01ARZ3NDEKTSV4RRFFQ69G5FAV",
    "allowed_classes": ["C3"]
  }
}
```

The profile is a real `vuoro-client-profile/v1` document validated by the
released Vuoro client. Its endpoint must match the fixed target, and its
`credential_ref` must be `file:` followed by the exact absolute
`credential_file`. Profile and credential files have the same private-file
constraints as the runtime configuration. The resolver rereads credential
bytes on each use; a changed profile requires recomposition. Request bodies
cannot select a Workspace endpoint, credential file, destination, clearance,
or output approval procedure. The current output contract and Workspace
membership still authorize each transfer.

For repair, the same protected file may contain:

```json
"repair": {"max_repairs": 1, "feedback_contract_ids": ["qualified-feedback"]}
```

`max_repairs` is1–3; contract IDs select existing current output-owner procedures.
They do not create approval authority. A non-null policy requires the same fixed
retention reader and a driver declaring support for separate `repair_context`.
Unsupported drivers, missing readers and malformed requested policies disable
the optional composition. The ordinary five-field configuration keeps repair
disabled. Configuration alone proves no native or feedback qualification.

The [generated repair contract1.1](contracts/repository-repair-v1.md) adds the
read-only `repair-feedback-context` operation. Only a caller that owns the parent
and is an actual enabled approver for the installed feedback procedure can read
its exact source/contract/generation/candidate selectors. The read creates no
approval; the existing output-release API remains the authority for a qualified
machine or other already-authorized procedure. Candidate model disclosure is
checked separately from Workspace readership. Unknown approval/repair replies
must reconcile the same saved bytes and keys, preserving current principal and
source authority.

The composition does not add a mutable profile to the remote execution API,
whose admitted external recipe remains `agent-http-v1`. It does not turn the
existing answer-only native harness into a mutable runtime or commission a
provider VM. The installed native VM driver, real failure-case qualification,
and deployment evidence are separate requirements.

## Development coordinator sessions

An ordinary database-backed worker can run a tool-enabled subscription CLI on
a synthetic fixture. This path uses the job lease and private result store.
It does not select the VM driver, advertise a qualified repository executor,
or accept a portable-work packet. The fixed HTTP harness and remote execution
contract remain unchanged.

Install a development bundle with an explicit grant pointing to an agent with
`tools: []` and a matching native-subscription model. Point that agent's
`harness` at a dedicated entry like this one. HTTP tools remain prohibited.

```yaml
id: fixture-editor
kind: coordinator-codex
authentication:
  mode: subscription
  credential_file_env: SOVITE_CODEX_AUTH_FILE
repository:
  id: sample
  synthetic: true
  mirror_root: /srv/fixtures/sample.git
  branch: main
  allowed_areas: [src, tests]
```

For Claude Code use `kind: coordinator-claude`, a `claude-subscription` model
and `credential_env: SOVITE_CLAUDE_OAUTH_TOKEN` in place of the file reference.
The Codex model adapter is `codex-subscription`. The usual provider destination,
class, authorization, inhibition, program ledger and result checks apply.
Set `return_contract: class-aware` and grant the submitting caller sufficient
output clearance to read the record and bundle. Neither kind is a default or
an HTTP capability. Route policies must name the grant, harness ID or harness
kind explicitly. A broad model selector cannot opt into tools.
Enforced mode fails with `coordinator_development_only`.
A missing synthetic declaration fails with `coordinator_synthetic_only`.
Setting it to false requires [explicit real admission](#coordinator-landing).

The model destination must declare `allowed_hosts: [chatgpt.com, auth.openai.com]`
for Codex or `allowed_hosts: [api.anthropic.com]` for Claude. Extra entries
do not expand access. The CLI and tools have a private network namespace.
The worker supplies an HTTPS proxy on session loopback through a single
Unix socket. Despite the full subscription declaration, the session proxy
accepts CONNECT only to `chatgpt.com:443` for Codex or `api.anthropic.com:443`
for Claude. It resolves the host outside the session and connects to a
checked public IPv4 address. Tools can also use this path. The proxy does
not inspect TLS content. Setup and idle connections time out after five
minutes. Traffic in either direction resets the idle timer.

Install Git, Bubblewrap with nested user, network and PID namespaces and
`--size`, and the CLI on the development worker. The worker uses cgroup v2
and a systemd user manager with delegated memory, pids and CPU controllers.
The following worker environment settings must be positive integers.

| Variable | Default | Scope |
| --- | ---: | --- |
| `SOVITE_COORDINATOR_MEMORY_MIB` | 2048 | Memory including tmpfs, with swap disabled |
| `SOVITE_COORDINATOR_PROCESSES` | 256 | Tasks including threads |
| `SOVITE_COORDINATOR_CPUS` | 2 | CPU quota in cores |
| `SOVITE_COORDINATOR_SCRATCH_MIB` | 512 | Shared scratch tmpfs including both clones, home, temporary files and verification |

For the optional Dockerfile target `coordinator-session`, follow the
[Claude supply procedure](OPERATIONS.md#optional-native-claude-and-opencode-tool-images)
with that target. It adds the pinned Codex package, Git and Bubblewrap.
Use a dedicated development worker on a host permitting unprivileged user
namespaces and nested Bubblewrap mounts. For Docker, add these options to
the worker's `docker run` command before the image name.

```sh
--memory=2g --memory-swap=2g --pids-limit=256 --cpus=2 \
--security-opt=seccomp=unconfined --security-opt=systempaths=unconfined \
--cap-drop=ALL --security-opt=no-new-privileges
```

Docker's `--memory-swap` is the combined limit. Matching `--memory` gives
`memory.swap.max=0`. The systemd user scope sets `MemorySwapMax=0` directly.
The image sets `SOVITE_COORDINATOR_CONTAINER=1` to use that existing cgroup
instead of creating a user scope. The container budget includes the worker.
In either case missing or looser limits, including a missing or nonzero
`memory.swap.max`, prevent startup of the attempt.

The two unconfined settings remove Docker's syscall filter and its masking
and read-only rules for sensitive system paths, exposing more kernel
interfaces to the entire worker. Keep this on an isolated development host.
No privileged mode or added capabilities are needed. Host security policy
must also allow namespace creation and mounting procfs.

Verified with offline fake Claude and Codex sessions on Docker using the closest
available layout because the pinned Claude supply image was unavailable.
The smoke image used `python:3.12-slim-bookworm`, the target's Debian
packages, UID/GID 10001, and read-only mounts of the source, Python
dependencies and fixtures. With default seccomp the startup probe failed
to create a namespace. With only seccomp relaxed it failed to mount procfs.
With both grants the sessions completed their expected success and refusal
paths. Omitting `--memory-swap` left 2 GiB of swap and the probe refused.

On Kubernetes configure the kubelet's `podPidsLimit` and verify the worker's
own cgroup reports a finite `pids.max` at or below the configured task limit.
Pod resource limits alone cannot set this. A limit visible only on a parent
pod cgroup is insufficient. If necessary configure the container runtime
to set the worker cgroup limit too. The worker container also needs
`securityContext.seccompProfile.type: Unconfined` and `securityContext.procMount: Unmasked`
for namespace creation and procfs mounts. Use a kubelet with `memorySwap.swapBehavior: NoSwap`
and verify the runtime sets `memory.swap.max=0` in the worker cgroup.
The startup probe reports `coordinator_limits_unavailable` if it cannot verify
the cgroup limits.

Use a canonical local bare SHA-1 mirror available to
both admission and execution. Keep the fixture and private state outside
system runtime directories. Use only disposable data approved for the
configured provider. The operator owns the synthetic declaration. Sovite
resolves `refs/heads/<branch>` during submission and stores its commit in the
job. Keep that object available through execution. A moved branch does not
retarget an admitted job. A missing object fails the attempt.

Submit the grant with MCP `begin_task` and an explicit permitted input class.
Read `GET /api/coordinator-sessions/{receipt}` as the submitting caller.
The record reports repository, base, head, session branch, harness kind,
model, start, stop and outcome. Before completion or on failure, head is
null and times reflect available job timestamps. On success MCP `task_status`
returns `result.session` and `result.candidate`. The latter uses
`sovite-repository-candidate-export/v1` with the session branch as the bundle
ref. Import that ref into a repository containing the base. The private
artifact preserves the branch after scratch cleanup. The worker never
publishes a ref to the mirror or a forge.

The CLI sees a remote-free scratch clone at `/work`, private home and temporary
space, and read-only system tools. Filesystem confinement fails closed if
Bubblewrap cannot start. A separate clean checkout receives the commits for
candidate checks. The CLI must leave a clean tree and linear commits on
`session/<attempt-id>` within the allowed areas. The intermediate bundle is
bounded to 4 MiB and the export is subject to the existing request size limit.
The original profile ended here with no forge credential, push, pull request
or merge authority. The operator decision of 2027-01-01 added a separate
[coordinator landing step](#coordinator-landing). The model still stops here.

### Boundary before real work

**Trust every caller of this profile with the provider credential.** The CLI
and its tools can read the supplied token or disposable Codex profile.
Use a dedicated test subscription. Refresh it outside the session. Codex
requires an integer JWT `exp` in Unix seconds (at most ten digits) more
than 60 seconds beyond both the current time and the job deadline to allow
for clock skew. Otherwise the attempt fails with `coordinator_access_token_lifetime`.
This is a lifetime check only. The provider authenticates the token.
The session gets a read-only `auth.json` with a placeholder in place of
the refresh token. The proxy denies `auth.openai.com`. This prevents
in-session refresh and replacement of the credential file, even temporarily.
The worker refuses literal
credential values in new Git objects (including intermediate history), the
export bundle and result. This check does not catch an encoded copy, such
as base64 in a committed file. A later outcome must establish a real
credential boundary before use with untrusted callers or real work.
There is no per-call spend guarantee. Keep real repositories out of this
profile until qualification and explicit admission. The [repository run contract](../sovite/execution_contract/repository-run-v1/README.md#mutable-executor-qualification)
requires current independent qualification of per-attempt isolation and
repository confinement, credential containment, exact binding, durable
checkpoints and candidates, predecessor reconciliation and bounded usage.
Verify deadline, cancellation, crash recovery, provider reservation and
settlement, and the [supervisor and guest boundary](native-recipient-guest-boundary.md)
including network controls before real dispatch. A sandbox claim or VM still
needs deployment evidence for those controls. Forge authority is separate.

## Coordinator landing

On 2027-01-01 the operator changed the earlier rule of no merge authority.
Dispatched coordinators are responsible for landing finished work on main.
The owner runs a separate command after release. Model sessions, workers and
ordinary repository runs have no forge authority. Only development mode
qualifies. No default bundle or chart grants landing.

### Policy and trust

Add a grant under the coordinator harness's `repository` before submission.
For example, for a declared synthetic fixture, replace the key placeholder
with the independent reviewer's raw Ed25519 public key in lowercase hex.

```yaml
landing:
  repository: forgejo:fixtures/sample
  target: main
  attempt_branches: session/*
  required_checks: [unit, integration]
  broker_review: not_required
  reviewer: fixture-reviewer
  review_key: "<64 hex digits>"
  excluded_paths: [src/release, tests/privileged.py]
```

The operator binds the canonical bare mirror to the exact registered locator.
Use a single integration owner and control database for each repository.
All invocations must share the same owner-only artifact directory and POSIX
file locks in its `.landing-locks` subdirectory. A process exit releases the
attempt lock. Do not remove locks while commands run.
An unfinished job reserves that locator across polls and restarts.
The target and mirror branch must both be main. The branch is always
`session/<job-id>-<attempt-number>`. Every commit and the prospective merge
against the mirror must stay within allowed areas. Exclusions are paths or
directory prefixes, including the workflow directories of GitHub, Forgejo and
Gitea by default. Only `allow_workflows: true` lifts the workflow default.
Keep the mirror current and retain the pinned base until recovery is complete.
Activation requires a nonempty check list and literal exclusions under the
broker's path rules. Use ASCII letters, digits, spaces and `._-+@/` only,
at most 4096 bytes overall and 255 per segment. Segments cannot be empty,
start or end with spaces, end with a dot or equal `.git` in any case.
Attempt patterns have a literal first segment and at least one slash.
Use plain branch names up to 200 characters (ASCII letters, digits, dots,
underscores, hyphens and slashes), starting with a letter, digit or underscore.
No `refs/` prefix, `..`, empty segments, initial dots or segment endings
`.` or `.lock`. Each `*` matches one or more characters within one segment.
Adjacent stars are invalid. The actual session branch must match the grant.

Both `forgejo:` and `github:` go exclusively through the broker's mediated
`POST /v1/landings`. The broker alone holds the forge credential. Configure
the isolated owner process with `SOVITE_LANDER_ORIGIN` (HTTPS origin),
`SOVITE_LANDER_CA`, `SOVITE_LANDER_CERT`, `SOVITE_LANDER_KEY` (file paths)
and `SOVITE_LANDER_TOKEN` (the certificate-bound broker session bearer).
Keep this environment and these files away from workers and model sessions.
Use the same subject for recovery. No fallback to a vended token exists.

A delegated session needs `repo.write` for publish, `pr.manage` for pull,
`pr.read` for status and `pr.merge` for merge. The request carries no target or
check names. Configure the broker with main, the same attempt pattern, at least
the same exclusions and exactly the same required checks. Keep policy revisions
synchronized. Set `broker_review` to `required` for broker-enforced approval
or `not_required` otherwise. Older synthetic grants default to `not_required`.
Sovite compares the broker's `target` and boolean `require_approving_review`
against the grant on every bound answer, including refusals. Equal commit IDs
on different branches do not establish agreement. Synthetic fixtures may
omit the branch and, unless approval is required, the review flag.

Sovite requires `success`, including on Forgejo. It compares
`required_checks` when returned and compares any `target_seen` and `merged_onto`
commit IDs against the mirror tip validated before dispatch. A mismatch or
a broker warning about an unverified or moved merge base requires operator
inspection (`operator_required`, failed). While reconciling an uncertain
merge, a read without evidence of a merge keeps the landing `unresolved`
even if policy or the target tip changed. If a later read shows a merge on
a different base, the receipt records the merge and the difference, and the
operator must resolve it. Only synthetic fixtures may omit this evidence from successful
status and merge answers. Aggregate status alone cannot verify
check names, the target branch, or check sources.

For a disposable bare mirror only, use `local:fixtures/sample` with
`synthetic: true`. This writes directly to the fixture. The attempt branch,
pull and merge records are Git refs. A synthetic check runner records success
by pointing `refs/sovite/checks/<sha256 of UTF-8 check name in hex>` to the
exact candidate head. Missing or stale refs block merge. The merge transaction
verifies the branch, pull, checks and old main, and creates a merge marker
atomically. Git sees only the mirror's objects and refs through a temporary
bare repository with the file protocol allowed. Keep the mirror and its storage
under operator control. Never use a forge mirror as the writable local fixture.

### Review and operation

```sh
sovite landing review-input "$receipt"
sovite landing run "$receipt" --approval "$signature" --wait 60
sovite landing status "$receipt"
sovite landing abandon "$receipt"
```

Have the designated reviewer examine the exact released revision in fresh
context independent of the author. Verify the base, head, repository, attempt,
grant digest, generation and artifact against the returned statement. Only
on approval, sign the decoded `message` string as UTF-8 without a trailing
newline using the reviewer's private Ed25519 key. Supply the detached
signature as hex. The key stays with the reviewer. The signature attests
to fresh context. Sovite cannot observe how the reviewer worked.
Running without approval allows publication and opening the pull, then
stops before merge. Candidate output supplies no approval. The review approval
key is only as safe as operator access to policy and the database. A session
with that access could substitute a key or change the records.

If broker policy sets `require_approving_review`, the broker separately
requires an eligible forge approval of that exact head. Neither approval
substitutes for the other. Sovite review alone provides no boundary against
a session able to reach and authenticate to the lander directly.

The owner checks release, scan digest and bundle binding, fetches into a
temporary bare repository and publishes only the new commits, trees and blobs
in `base..head` (8 MiB request limit). The broker checks the actual target
and candidate again. Rebase on divergence or conflict. Never force a ref.

### Outcomes and recovery

Each port step records intent, then a dispatch marker immediately before the
call, then an audited receipt with the sanitized answer and next state. Git
and broker calls run outside database transactions. A crash can leave an
intent or dispatch marker without a receipt. Treat a dispatch as possibly
sent even if the process died before the call reached the broker. Status reads
the verified local journal, including denials, after revocation. Records name
the local Unix operator, submitting caller, repository, artifact and candidate
head when available, reviewer and required checks. Use nonsecret policy names.
Upstream messages, unrecognized reason strings and signatures are omitted.

Run `status` to inspect the journal. Use `run` with the original receipt and
approval to resume. Each nonterminal state reserves the repository.

| State | Recovery |
| --- | --- |
| `not_started` | Correct the admission or release problem and run. There is no reservation yet. |
| `publish`, `pull` | Restore access and retry the same operation. The broker recognizes prior effects. Abandon ends local work without deleting refs or closing a pull. |
| `status`, `ready` | Fix pending or failing checks and supply approval again, or abandon. A new invocation reads status and verifies review again before merge. A rejected local atomic update also allows abandon. |
| `*_in_progress` | Wait for the owner. After a crash, run to record the interruption and resume, or abandon before merge dispatch. A merge dispatch without a receipt already shows as unresolved. |
| `unresolved` | Run to read the bound pull again. No second merge is sent. Open and closed both keep the reservation because the original request can still land. Only evidence of a merge or explicit resolution releases it. |
| `operator_required` | Inspect policy, mirror and broker receipts. Before any possible merge, abandon and start a corrected attempt. After possible dispatch, use resolve. |

Sovite retries a merge from `status` only on a bound answer to that
merge with matching policy, `repeated: false`, and one of the following
`refused` reasons. Only `forge-read-failed` also qualifies with outcome
`failed`. This classification depends on the broker implementation in
`src/cred_broker/landing.py` and `src/cred_broker/forge_merge.py`.
Recheck it when upgrading the broker. These gates run before dispatch
or on Forgejo's second pass after the first POST received HTTP 405,
which the broker treats as a definite rejection.

* `review-missing` means the broker checked approval of the exact head
  and stopped before the next merge request.
* `checks-not-successful` means a pending or failed head check stopped
  the broker's readiness check.
* `pull-request-not-mergeable` means the forge's mergeability result
  blocked the attempt during the broker's preflight.
* `forge-read-failed` means a prerequisite forge read failed. When a
  merge may have been accepted, the broker instead reports missing
  confirmation as `merge-unverified` or `forge-outcome-unknown`.

A repeated refusal, an unknown outcome or `forge-merge-refused` cannot
establish no change. The last can follow a merge request to the forge.

Transport failures, HTTP 400/401/403/409, an inactive session and unknown
merge answers leave a possible send unresolved. A status refusal cannot
clear that uncertainty. Candidate refusals such as exclusions, excessive
history, size limits or a required rebase end the attempt as `refused`.
A new, bound publish refusal with an unfamiliar reason also releases the
repository unless a prior effect remains possible. Environmental refusals
allow retry. An ordinary closed pull before dispatch ends as `closed`.
Other terminal states are `merged`, `merged_elsewhere` (another branch),
`merged_by_other` (external merge), `abandoned` and `operator_declared`.
All terminal states release the reservation. A merged status alone after
dispatch establishes the pull state without identifying the merger.

Before resolving `unresolved` or `operator_required`, stop concurrent
landing work. In the broker's landing receipts match the repository,
subject, branch, candidate head and pull number to the merge dispatch.
Find the answer receipt for that merge after its last `started` receipt.
A status read, an open or closed pull, or elapsed time cannot establish
that the request finished. If the answer leaves the forge operation
uncertain, reconcile the forge's request logs and target history to
verify completion or rejection. If the receipt is missing or you cannot
rule out a pending request, keep the reservation and investigate.
For a local fixture, verify that the owner and its Git subprocesses have
exited and inspect the merge marker and main.

Record the observation with e.g.
`sovite landing resolve "$receipt" --observed closed --target-head "$sha"`.
Use `closed` or `still_open` with the actual target tip, or `merged`,
`merged_elsewhere` or `merged_by_other` with the merge commit. Only
`merged` and `merged_by_other` can receive confirmation. It corroborates
the commit on the target, without identifying who merged it. The local
route requires the attempt marker at that commit and ancestry on main.
For the broker route Sovite attempts a fresh authorized status read.
After revocation or without agreement it records an unconfirmed
declaration. A merge on main cannot confirm `merged_elsewhere`. Even corroborated
declarations remain separate from automatic success. Neither abandon nor
resolve undoes a change.

CLI errors exit 3 for refused, 4 for failed, 5 for unknown and 6 for
unfinished. A declaration exits 7 on resolve and subsequent run or status,
with `resolved_by`, `declared`, `confirmed` and `target_head`.

A missing or truncated audit record (including the last one) requires
manual repair. On `history_invalid`, stop all writers, preserve the damaged
database and quarantine affected repositories. Recover the complete audit
chain and matching head from a trusted backup and transaction logs. Verify
with `sovite audit verify` and reconcile the recovered dispatches with broker
receipts and forge or local refs before resuming. Never truncate the chain
or reset the head to make it verify. If the missing history cannot be
recovered, keep the repository blocked for manual incident recovery.
A valid chain ending in an intent or invoke uses normal crash recovery.

### Before the first real repository

There are no real admissions by default. Keep them disabled until the
[coordinator qualification requirements](#boundary-before-real-work) are
met, the repaired broker is deployed and qualified on disposable repositories,
and the operator has completed **Before first real use** in the cred-broker
project's `docs/landing.md`. Review **Landing** in its `docs/threat-model.md`,
especially what candidate code can do in CI. Record that assessment and the
review decision. Verify owner isolation, mirror association and synchronized
policy above. Explicitly set `broker_review` in the landing grant. Verify
the deployed broker returns `target` and `require_approving_review` on every
bound answer, `required_checks` and
`target_seen` on successful status and merge responses and `merged_onto`
for merged pulls, including recovery reads. Missing evidence on a real
repository fails the landing as `operator_required`. Only then set `synthetic: false` on that repository and
`admit_real: true` in its specific forge landing grant. This exception never
admits the local implementation or enforced mode.
