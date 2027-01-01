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
An absent or false synthetic declaration fails with `coordinator_synthetic_only`.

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
profile. The [repository run contract](../sovite/execution_contract/repository-run-v1/README.md#mutable-executor-qualification)
requires current independent qualification of per-attempt isolation and
repository confinement, credential containment, exact binding, durable
checkpoints and candidates, predecessor reconciliation and bounded usage.
Verify deadline, cancellation, crash recovery, provider reservation and
settlement, and the [supervisor and guest boundary](native-recipient-guest-boundary.md)
including network controls before real dispatch. A sandbox claim or VM still
needs deployment evidence for those controls. Forge authority is separate.

## Coordinator landing

On 2027-01-01 the operator made dispatched coordinator sessions responsible
for landing their finished work on main. The coordinator invokes a separate
owner process after the confined model exits. The worker never starts this
process. Enforced mode, non-synthetic repositories and ordinary repository
runs cannot use it. No chart setting enables it.

Before submission, add this example under the coordinator harness's
`repository` in a trusted development bundle. The operator owns the association
between the synthetic mirror, remote, CI contexts and reviewer. Use a dedicated
harness for each grant. Treat the HTTPS origin as a credential recipient.

```yaml
landing:
  repository: forgejo:fixtures/sample
  origin: https://forge.example.invalid
  target: main
  required_checks: [unit, integration]
  reviewer: fixture-reviewer
  excluded_paths: [src/release, tests/privileged.py]
  accept_forgejo_release_authority: write-repository-spans-files-prs-and-releases
```

The target must equal the configured branch and be `main`. Every changed path
in every commit must be in an allowed area. Exclusions are exact relative
paths or directory prefixes. The default also excludes workflows in
`.forgejo/workflows`, `.gitea/workflows` and `.github/workflows`. Setting
`allow_workflows: true` lifts only that default. It cannot expand provider
permissions or override explicit exclusions.

List every required CI context or check-run name. At least one is required.
Use an independent reviewer account controlled separately from the coordinator
and the forge writer. Its latest decisive review must approve the exact head,
must remain current and cannot be by the PR author. The repository must
enforce the checks, review and target protections server-side for this writer,
including protection against bypass and retargeting. The REST calls pin the
head. They cannot atomically pin main, review state and statuses together.
Require trusted CI producers and reserve the `session/` branch namespace.

### Operating and recovering a landing

Use the trusted Sovite operator environment with access to the existing
database and private artifact store. Pass the original job receipt.

```sh
sovite landing run "$receipt" --target main --wait 60
sovite landing status "$receipt"
sovite landing abandon "$receipt"
```

Only `run` starts or resumes publication. `status` reads local history without
contacting the broker or forge. The output shows the next step, any open
intent, PR number when known, and ordered events with timestamps and fixed
outcomes. An intent commits before each push, PR open, verification or merge.
A receipt references that intent and the same attempt, target, refs, artifact
digest, policy generation and grant digest. The owner checks the audit chain
and event order. Protect the database and retain external audit checkpoints
to detect replacement of the entire local history.

The owner reauthorizes the job and matches its release event to the stored
artifact. The worker's successful credential scan covers uncompressed objects
including deleted files, bundle bytes and the final result. A release must
include its scanned bundle digest. Older sessions without that evidence require
a new session. The owner imports into a fresh bare repository and checks
ancestry and mergeability against freshly fetched main. A clean advance is
allowed. For `rebase_needed`, refresh the mirror and run a new session. There
is no force push, branch rewrite or automatic rebase.

The attempt branch is `session/<job-id>-<attempt-number>`. Resume reuses the
exact branch and PR and checks for a completed merge before retrying. A
conflicting ref, mismatched PR or closed unmerged PR stops publication.
Pending checks poll at five-second intervals within the wait budget. A single
request may outlast the budget. Missing or failed checks and missing approval
stop the command. Rerun after CI or review changes. All gates run again before
merge. Each effect holds the database authority lock through its receipt,
which can delay other operations on a slow forge. Use a dedicated development
instance. The lock is released between polls.

Abandonment records a terminal local stop. It never deletes a branch, closes a
PR or undoes a merge. An interrupted push or PR creation may have succeeded.
Inspect the recorded branch on the forge before cleanup. An uncertain merge
must be reconciled against the forge before abandonment can finish. A revoked
grant blocks further effects. Local history remains readable.

### Broker and first use

Provision Git with `merge-tree --write-tree`, a trusted PATH containing the
packaged `credctl`, trusted TLS roots and an enrolled identity for exactly
one registered synthetic repository. The Git HTTPS URL must resolve at the
broker to the same repository as the canonical API locator. Grant only
`repo.write`, `pr.manage` and `pr.merge`. The Git helper receives the full
repository path. REST operations use `credctl exec` with that repository and
one capability at a time. Leases live only in the Git/helper or isolated
request process for that operation. No token goes into the job, model,
journal, command arguments, configuration file or poll loop. Lease expiry
is broker-controlled. Sovite caches no lease and does not revoke it remotely.

Forgejo's `write:repository` also permits releases. The exact opt-in string
above acknowledges this gap for synthetic development only. On GitHub use
`repository: github:OWNER/NAME`, `origin: https://github.com` and omit the
Forgejo acknowledgement. Only public repositories with anonymously readable
checks and statuses qualify. Private or inaccessible check data yields
`github_public_checks_required`. Anonymous API rate limits apply.

The tests use local Git and simulated wire responses. Before relying on the
path, exercise the enrolled identity, exact remote mapping, permissions,
status and review payloads, branch protections, races and recovery on a
disposable synthetic forge repository. Before admitting **any non-synthetic
repository**, the broker needs narrower Forgejo operations excluding release
authority or broker-mediated operations, and GitHub check and status read
permissions (`checks:read` and `statuses:read`). Only the operator can lift
this precondition. This implementation continues to reject real repositories
even if broker capabilities change.
