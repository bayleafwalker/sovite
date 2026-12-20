# Comparative runtime pilot and decision roadmap

20 December 2026 · proposed commissioning sequence

[Architecture](../runtime-pilot.md) · [Runbook](../operations/runtime-pilot.md) · [Observation protocol](../operations/runtime-pilot-observation.md)

The decision is profile-specific. Would a returning user benefit enough
from keeping process memory to justify a second scheduler, snapshot store
and privileged worker pool? We currently have implementation and local
test coverage. There is no measured winner.

## First gate before real work

Keep the native pod as the candidate and park Substrate behind the same
driver boundary. Only the credential-free fixture may proceed independently
of this gate. There is no reason to put private work through either runtime
to discover whether an HTTP call still leaves a worker after authority ends.

- First verify rejection at the final adapter call, including after a
  blocking renewal. A polling loop alone leaves a dispatch interval.
  Uncertain renewal must preserve the operation key and drain local work.
- Independently verify the recipient at semaphore acquisition, through a
  partition and at result disclosure. Require expiring, attempt-bound
  authority with local enforcement at the harness. A disconnect cannot
  revoke an already accepted remote action by itself. Test a late request
  arriving after cancellation and replay against a completed ledger row.
- Verify old effects cannot reach the resource owner. The owner's gateway
  polls outbound, checks each exact request including current target
  preconditions and releases only authorized results. Neither a shared
  network nor an old execution grant gives an actor a direct path.
- Keep ordinary native inference behind an existing egress gateway where
  feasible. Verify that only approved requests receive provider headers.
  Credentials excluded from a process can still authorize a disclosure.

The fixture's revocation result establishes none of these installation
properties. Keep the existing operational shutdown path until all four
have independent evidence.

The worker now rejects a failed renewal before transport. The opt-in
[recipient permit procedure](../operations/native-permits.md) adds owner
checks through the lifetime of the fixed native harness request. Both
need qualification against the installed images and network. Legacy
`/run` still requires the existing operational shutdown procedure. The
effect gateway and provider egress remain independent prerequisites.

## Implementation plan

| Stage | Owner | Deliverable and exit evidence | State |
| --- | --- | --- | --- |
| 0. Freeze the experiment | Sovite | One closed Plan, same guest digest, bounded inputs, CLI, independent response oracle, six cases | Source |
| 1. Bind two runtimes | Sovite | SIG claim + pod lifecycle, Substrate control RPCs + router, verified target identity, interruption and cleanup tests | Source |
| 2. Prepare a disposable site | Deployment owner | Inactive renderers, placement, quotas, identity, network and admission policy, one-use procedure, pair check | Site change, no live installation |
| 3. Commission each arm | Operator | Verified digests, actual controller and policy health, rejection controls and first clean guest round trip | Pending lab |
| 4. Collect comparable evidence | Independent observer | All trials, failed attempts, matched resource observations, raw digests, disruption windows and post-run inventory | Pending lab |
| 5. Decide by workload | Operator and service owner | Signed decision record per workload, failure budget, cost basis and recovery proof | Pending evidence |
| 6. Qualify an optional worker | Sovite and deployment owner | Real execution owner, lease, result and revocation tests, bounded rollout and rollback in an isolated pool | Separate release |

### First installation

1. Freeze both repository commits and hashes for the runner, guest,
   controllers and sandbox runtimes. Check the two contracts together
   before provisioning. Verify the isolated cluster identity, DNS,
   certificate APIs, worker kernel, node placement and image pulls.
2. Install SIG first. Verify one positive claim and denials for altered
   template, metadata, service account, image and privileged connection.
   Check the real pod uses gVisor. Confirm actual admission prohibits
   template patch under the same identity that can suspend it.
3. On an equivalently provisioned clean lab install Substrate. Establish a
   fresh trust root, PostgreSQL and S3. Confirm actor routing, egress denial,
   template pinning, worker limits and a durable checkpoint. Test a valid
   wrong identity alongside the authorized client. A timeout is insufficient.
4. In both labs verify the absence of production routes and credentials.
   Inhibit during startup and resume, rotate credentials while idle and
   attempt to present the previous permit after replacing the Job.
   Compare control-plane observations with the application stream.

If an arm cannot meet placement, identity, resource or isolation requirements,
stop it. Record the failed precondition. Do not silently drop restrictions
or count the other backend as a successful retry.

### Comparison campaign

Run an initial functional pair per case. For the decision, propose five
matched rounds per case, alternating which arm starts. Allow one overnight
round per night. Five rounds are enough to expose large repeatable
differences. They support neither a tail-latency claim nor general reliability
estimates. Increase repetition if operational variation could reverse the
choice. Freeze the decision threshold and acceptable recovery window with
the operator before the measurement campaign.

1. Keep input digests, limits, topology, idle windows and cache warmth
   matched. Assign a round number and preserve every attempt, including
   Jobs that never emitted a receipt. The report pairs final receipts in
   time order within each arm. Use separate files per round if there was
   a missing attempt. Never silently shift the remaining pairs.
2. Capture end-to-end delay, memory and scratch retention, absolute idle
   footprint, incremental RSS, requests held, local disk, snapshot bytes
   and operator intervention. Inspect results at one and five dormant
   sessions. Separate the twenty-session stress cohort. Record time to a correct answer after a cold fallback.
3. Require an outside record for pod loss. Repeat with a second eligible
   worker before drawing a node failover conclusion. A crash requiring an
   explicit revert is a recovery cost. Preserve it as a failure.
4. Change the installed runtime version while a disposable session sleeps
   in a separate upgrade campaign. Retain work outside process memory.
   Test restore, permitted cold fallback, node rollback and orphan removal.
   Do not merge version cohorts into one report.

### Decision record to complete

| Question | Required evidence |
| --- | --- |
| Does either arm bypass current authority or disclose state across sessions? | Zero unexplained mismatches across positive, negative and interrupted runs. Stop on any breach |
| Can the service recover from an unknown outcome? | Observed ownership chain, attempt history, exact cleanup and restore proof without repeating effects |
| How much does memory help? | Time to a correct follow-up with a saved intermediate result versus a restored process and a clean rebuild |
| What does it cost when nobody returns? | Absolute idle consumption and reservation, snapshot and DB cost, recovery effort, upgrade burden |
| Which profiles justify adoption? | Decision per workload, assumed return frequency, versions, owner, evidence digests, rejected alternatives, reevaluation trigger |

The small probe establishes lifecycle behavior. It cannot answer the third
question by itself. Before adoption run an identical representative workload
with a portable intermediate artifact. Include a cold Substrate run using
that same artifact. Change the source between turns to catch stale answers.
Preserve the cheaper implementation if the outcome is otherwise equivalent.

## Conditions for reconsidering shared workers

Require measured idle pressure at ordinary session counts. Compare
five pods that retain live state, five stopped pods with a saved worktree
and transcript on scoped persistent storage, and a complete worker budget
including its control plane. If the saved artifact suffices, prefer it.
A PVC can preserve the files while the process restarts. The scratch-only
baseline in this pilot intentionally makes loss of RAM observable.

Require evidence of acceptable worker privileges and per-actor S3 transfer
scope before operational adoption. An atespace role does not narrow a
storage plugin credential. Verify revocation across restore. Test a pair
of workers on the same compatible CPU platform, observing distinct node
and worker identities before and after a confirmed memory checkpoint.
A replaced pod on one worker proves no cross-node migration. Include
runtime upgrades where a filesystem-only fallback is the expected result.
Maintain a portable record of work and evidence independent of snapshots.

## Roadmap after the pilot

**A. Production execution integration.** Only for a profile that earns it,
add a separately versioned installed compute profile and worker adapter.
Bind the current execution lease, instance, generation, attempt and target
digest to a durable operation record before dispatch. Store provider IDs
at creation. On ambiguous transport failure, fence the attempt, recover
the existing resource or mark the outcome unknown. A successor starts
from a portable work record after explicit authorization. Require real
qualification, reader checks and an independently tested kill switch.
Canary one private read-only task. Roll back by inhibiting the new pool,
closing its endpoints, draining owned jobs and retaining unresolved evidence.

**B. Release and delegation.** Test an approved and withdrawn release of
the same retained synthetic result. Restore both sessions, allow both
private reads, prove only one release succeeds, and search receipts,
titles and telemetry for a private marker. Repeat with a deliberately
stale publisher that the evaluator must reject. Externally initiated
sessions may submit a typed proposal. A separate private execution obtains
its own authority and workspace. No arbitrary prompt, writable state,
checkpoint, callback URL or elevated credential crosses the boundary.

**C. Protected operations.** Extend the resource owner's versioned
catalogue with a single named health projection. Preserve current
classification limits. A later mutation on a disposable canary needs
independent authority, an exact target UID and precondition, stable
operation identity, evidence after ambiguous responses, short expiry and
admission that confines the write. Desired state still goes through review.
No backend gains a general service account to reach protected resources.

**D. Optional orchestration and exposure.** Evaluate kagent's harness and
conversation management only against a demonstrated gap. Reuse an existing
agent definition while keeping workloads separate by caller and trust.
Qualify one private endpoint before considering any public route. An
alternate protocol must preserve the same operation, output and caller
limits. Retire a redundant component when the replacement passes the same
failure and recovery tests.

Each stage can end the work. If the workload rarely returns, a dedicated
pod plus a saved result may be all that is worth operating.
