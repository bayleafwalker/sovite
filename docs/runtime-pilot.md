# What does keeping the process buy us?

Design decision and experiment protocol · 20 December 2026 · implementation for isolated evaluation

A user returns to a session after a night away. The useful question is how
long it takes to obtain the next **correct** answer, which information can
still be used, and how much capacity the installation held overnight.
A fast answer from the previous user's process would score very well on
latency. It should disqualify the installation.

Use a dedicated sandbox pod as the primary candidate. Park shared workers outside operational routing. Compare it with a suspended
actor on a shared worker. Keep the existing execution path as the operational
default. No selection, grant or installation is made by this decision.

[Build and run](operations/runtime-pilot.md) · [Collect and compare](operations/runtime-pilot-observation.md) · [Plan and roadmap](plans/2026-12-20-runtime-pilot.md)

## Scope and ownership

The pilot is a separately invoked Sovite execution path for a **fixed,
synthetic, public input**. It has no production queue consumer, provider,
tool invocation, credential vending, private material or outward-facing
listener. Installing the package adds a CLI. It never schedules a trial by
itself. There are no database migrations. The runner imports the existing
[execution environment exclusions](../sovite/runtime_boundary.py).

| Decision | Owner in the pilot | Evidence or limit |
| --- | --- | --- |
| Which code and images can run | Site operator controlling the lab | Immutable input digests, approved Job, published CRD and RPC definitions |
| Which backend, case and hold time | One explicit Plan + current Job permit | A second backend requires a new Job. No automatic substitution |
| Where to place a session | SIG controller or Substrate worker scheduler | Kubernetes UID chain or actor UID, template UID and selected worker pool |
| When to resume or disclose observations | Sovite pilot runner | Projected permit, per-session revocation and typed release checks |
| Who can independently witness loss, RSS and storage | Separate observer | Raw evidence, digest and a time-bounded attestation |
| Who can touch a protected resource | Its own resource owner | Neither backend receives any such permission |
| How to accept work | Existing work owner | The report cannot commit an outcome or issue qualification |

Ordinary services retain Deployments or StatefulSets. Bounded batch work
can still use Jobs. A later caller integration must pass existing Sovite
execution, result and qualification checks. Any future protected operation
also requires the [resource owner's decision](contracts/resource-owner-v2.md).
A session handle conveys no authority.

## Components and trust

```mermaid
flowchart TD
    O["Lab operator"] --> P["Job permit"]
    P --> R["Sovite trial runner"]
    R -->|SIG only| S["Claim and Sandbox"]
    R -->|Substrate only| A["Actor control API"]
    S --> K["Isolated pod"]
    A --> W["Worker pool"]
    W --> G["Sandboxed actor"]
    W --> B["Private snapshot store"]
    R --> E["Bounded observations"]
    X["Independent observer"] --> C["Offline comparison"]
    E --> C
```

A trial selects **one** branch. The guest implements a tiny HTTP service
inside the sandbox. The same image handles both arms. Only the trusted
runner has management identity. SIG uses a short-lived Kubernetes token,
a constrained namespaced Role and admission. Substrate uses an mTLS control
channel and a separate authenticated CONNECT to its router. Guest input is
a closed operation name, a random session identifier and a request nonce.
No caller selects a command, URL, namespace, account, model, image or policy.

| Property | SIG Agent Sandbox 1.0.15 | Agent Substrate 1.1.0 |
| --- | --- | --- |
| Provisioning | Claim on a zero-reserve pool, one gVisor pod per active session | Fixed actor template, gVisor worker, golden snapshot disabled |
| Authority boundary | Pod, ServiceAccount, namespace, admission and network policy | Actor identity and policy within a trusted worker and control plane |
| Resource assignment | 250m CPU and 256 MiB requested, 500m and 512 MiB limits | 500m and 512 MiB actor limits inside a worker reserving 4 CPU and 8 GiB |
| Pause | Suspended condition and backing pod absent, no PVC | Synchronous durable memory checkpoint, matching generation, no worker assignment |
| Restore | New pod UID, same sandbox UID | Same actor UID. Measure whether RAM actually survived |
| Cleanup | Foreground claim deletion by UID, wait for four objects to disappear | Conditional actor deletion by UID and version, wait for absence. Verify bucket retention separately |

The worker reservation is real even while every actor sleeps. The same guest
limits do not equalize the cost of the two systems. A Kubernetes scheduler
sees a worker, while Substrate places actors. Atespaces and worker label
selectors require their own authorization. Cluster RBAC on a worker
namespace alone cannot protect its capacity. Use a disposable installation
with only one atespace, one pool, one trusted runner and no protected routes.
An editor or a compromised router can affect other actors in that installation.

The two gVisor integrations also differ. SIG uses a node RuntimeClass.
Substrate supplies sandbox assets through its own infrastructure and its
worker needs elevated capabilities. Substrate's release and restore
permissions, S3 scoping and tenant separation require independent testing.
Use separate fresh lab installations or rebuild the lab between arms. Keep
the host shape and network environment comparable.

## Lifecycle and failure semantics

1. Inspect a disabled plan and install the fixed profile. Create a suspended
   Job. A trusted operator checks the observed Job and binds an expiring
   permit to its UID, exact images, case, backend and hold length. Recreating
   a Job under the same name changes the UID. Never issue permits by Flux.
2. On launch, verify the mounted permit and excluded environment. Allocate a
   fresh trial ID and a fresh random session ID for every creation. Record
   the intended locator before calling the management API. Successful
   creation supplies ownership. Refuse adoption on collision or lost reply.
3. Re-read the permit at execution boundaries, including after backend
   preflight and before guest traffic. Read it every second while holding.
   A permit cannot extend its original expiry. Cancellations inhibit new work.
4. Send a fixed request over the backend-specific route. Accept only the
   matching nonce and expected body shape, dependency edges and counter.
   A boot marker detects process continuity. A file in private scratch
   detects filesystem continuity. The response is never copied into logs.
5. Suspend or observe disruption when the case calls for it. Check the same
   target before resumption. A cold response must have a fresh marker and
   zero counter. A warm response must have the original marker and prior
   count. Both must accept the next increment. Inconsistent state fails.
6. Recheck before releasing the fixed observations. Failure suppresses all
   sample observations, including when a second failure prevents cleanup.
   Only controller status and resource locators remain for recovery.
7. Close every created or uncertain session. No mutation retry by alternate
   backend. Cleanup can proceed after inhibition only for resources whose
   original ownership can be established. If the controller or process
   disappears, the operator reconciles the recorded identity independently.

Projection changes are eventually visible. The permit cannot cancel an
already accepted RPC or recall an earlier disclosure. Job UID checks assume
a protected control namespace. They do not authenticate an arbitrary pod.
The pilot cannot guarantee exactly-once scheduling. Duplicated Jobs, missing
final lines, unknown ownership, ambiguous cleanup and a retained actor after
the claimed stop all require investigation. SIG has a 24-hour claim expiry.
Do not assume orphaned Substrate actors expire with the Job.

## Experimental matrix

| Case | Intervention | Observable result | What would invalidate it |
| --- | --- | --- | --- |
| repository | Parse three frozen Python sources with AST, no code execution | Five exact direct dependency edges | Wrong graph, extra keys, wrong nonce |
| service | Send five sequential counter requests | Same process, counts one through five | Restart or repeated result |
| overnight | Suspend for eight hours, then read and increment | Cold or warm, scratch retained or lost, latency to read | Missing suspension proof or inconsistent counter |
| density | Create and suspend five sessions sequentially. Hold all, then resume and close one at a time | Baseline and idle RSS, storage delta, recovery distribution | Confusing dormant sessions with simultaneous active users |
| revocation | Withdraw one controller-side session grant after suspension | Both attempted resume and release denied. A stale-authorization regression double must fail | Guest re-entry, release or silently missing refusal |
| worker-loss | Independently disrupt an active disposable backing pod | Recovery on the same logical resource or explicit failure | No witnessed original and replacement UIDs, or missing disruption window |

The optional `density-20` stress profile retains the original twenty-session
exercise as a separate cohort. It is excluded from the default report.
It cannot justify a shared worker for a five-session population.

The repository case is a small control. It does not measure large repository
indexing. The service case exercises state across requests, without proving
high availability. The revocation case tests the runner's checks on the
real lifecycle. It cannot establish model behavior, isolation against
malicious code, live operator propagation or the release policy of a
production resource owner. Those require separate negative controls.

## Metrics, provenance and decision rule

Measure startup from first management call through the first correct
application response. Resume includes readiness, management checks and a
validated state read. Both include transport overhead, including grpcurl
startup on Substrate. These are elapsed workflow costs. They do not isolate
hypervisor performance. Record the subsequent increment as a correctness
check. Compare successful pairs while retaining every planned, failed,
unwitnessed and incomplete attempt in the experiment ledger.

The [offline report](../sovite/runtime_pilot/report.py) computes per-trial
medians, matched differences and retention fractions. It neither signs nor
authenticates input. Never infer zero cost from missing data. Compare fixed
costs, actual usage and requested resources separately. Record the number of
sessions returning and observed waiting time per day, including rebuild and
operator recovery. Include checkpoint upload time, retained snapshot bytes,
database and object store overhead, egress and engineering time in the decision.

Prefer the simpler dedicated pod whenever correctness and usable capacity
are comparable. Consider Substrate for a specific profile only if repeated
paired observations show useful state actually survives, and the saved time
or admitted workload is material at the expected return frequency after
including its fixed costs. Require no unexplained authority, isolation,
lifecycle or evidence failures. A faster median cannot offset a containment
failure. If both fail, keep existing execution unchanged.

## Implementation and upstream contracts

- [Driver boundary and permit](../sovite/runtime_pilot/contract.py), [trial logic](../sovite/runtime_pilot/runner.py), [probe](../sovite/runtime_pilot/guest.py).
- [SIG adapter](../sovite/runtime_pilot/sig.py) and [pinned SIG API](https://github.com/kubernetes-sigs/agent-sandbox/tree/ad761ce1c5272ec8c3f5074fce2d3374b9ef6dc3).
- [Substrate adapter](../sovite/runtime_pilot/substrate.py), [pinned control protocol](https://github.com/agent-substrate/substrate/blob/16a64bfcacc70d0c151d3a4be810fe87632f34a5/api/ateapi/v1/ateapi.proto), [worker placement](https://ate.dev/docs/reference/api-guide/), [snapshot fallback](https://ate.dev/docs/reference/sandbox-classes/) and [security status](https://ate.dev/docs/security/security/).
- [Job semantics](https://kubernetes.io/docs/concepts/workloads/controllers/job/) and [projected ConfigMaps](https://kubernetes.io/docs/concepts/configuration/configmap/).
