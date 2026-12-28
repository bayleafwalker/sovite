# Declarative agent lifecycle and independent work authority

This is a reference operating path for an existing Sovite installation. It
adopts the installed Helm/Flux, Kubernetes and identity machinery; it is not a
new infrastructure controller, a provider-specific Terraform integration, or a
new work owner. No live installation is asserted by this document.

| Responsibility | Existing owner | Evidence needed before relying on it |
| --- | --- | --- |
| Desired configuration and infrastructure | Git, Helm/Flux (Terraform for external infrastructure where selected), Sovite bundle compiler | Reviewed configuration generations, rendered deployment binding, platform-native plan/diff |
| Workload identity and credentials | Installation identity issuer, Kubernetes service accounts where applicable, separately provisioned secret references | Effective identity, audience, expiry and target enforcement observed independently |
| Execution | Sovite worker and configured native execution/model services | Exact bundle generation, qualification and runtime binding, owner-issued job/attempt records |
| Current work authority | Sovite active grant/inhibit/qualification checks; work owner on the work boundary | Current decision at admission, execution and release, rather than an IaC success result |
| Work-scoped state | Sovite job/attempt and artifact owners; explicitly scoped workspace and credentials | Same work/run correlation and negative isolation checks across independent work |
| Accepted result | Work/acceptance owner (e.g. the Vuoro-composed Sprintctl owner) | Owner decision against the expected work release and verified evidence; completion/receipt is not acceptance |

## Review and reconcile

1. Freeze the reviewed baseline declarations and the proposed desired bundle in
   the operator repository. Keep runtime state, provider memories, artifacts,
   credentials and acceptance records out of the provisioning inputs. Store
   secrets through the existing secret management path.
2. Run the declaration-only plan:

   ```sh
   sovite provision-plan --baseline baseline.yaml --desired desired.yaml
   ```

   For hosted generation comparison supply the matching, separately retained
   hosting envelopes using `--baseline-envelope` and `--desired-envelope`.
   Omit these only when comparing non-hosted declarations. The plan exposes
   changed resource IDs, relative order changes among retained IDs, top-level changes, and generation effects, not
   instruction text or resource values. A change that only reorders resources
   exits 1; see [activation guards](#activation-guards). Its baseline is a supplied declaration,
   not an observation of the active installation. Its output is private
   operational metadata, not a qualification or authority record.
3. For Kubernetes, use the existing
   [render-only deployment review](OPERATIONS.md#provision-kubernetes) and the
   infrastructure owner's Terraform plan or Flux/Helm review as applicable.
   Compare actual resource identities and versions with the desired bindings.
   Reconciliation may change or recreate resources; explicitly review deletion,
   credential rotation and state ownership. Do not import mutable job state or
   agent-generated memory as an IaC resource.
4. Observe the actual current generation through the operator's overview or
   supported owner interface. Compile the desired revision without activating
   it. Compare the server-returned generation to the reviewed desired
   generation, and name the baseline generation as the activation precondition:

   ```sh
   sovite compile desired.yaml
   sovite activate "$DESIRED_GENERATION" --expected-current "$BASELINE_GENERATION"
   ```

   Supply the two full digest values from the respective verified records.
   Hosted compilation and activation still require distinct author and activator
   credentials and the existing control endpoint. The guard is checked under
   the authority lock; a concurrent change to the active generation refuses
   activation. A 409 requires observation and review, not an automatic retry.
   An old hosted service lacking this guarded route refuses the call rather
   than falling back to unguarded activation. The guard checks configuration
   identity, not an epoch or a promise that no work or permission changed.
   The guard is compare-and-set only. It does not check or record that the
   change was reviewed; keep that evidence in the operator repository.
   First installations use the existing explicit initialization procedure.
5. An activation changing generation blocks old queued work and requests
   cancellation of running work; cancellation is not proof that an external
   effect stopped. Existing inhibits are not cleared by activation. Validate
   current qualification, identity and runtime binding before resuming dispatch.
   Retain owner records of accepted and in-flight work; do not replace them
   with the provisioning plan or provider session status.
6. Qualify the actual deployment using the existing
   [commissioning contract](plans/2026-11-15-commissioning-qualification.md).
   Verify two unrelated work requests with distinct identities/state scopes,
   reject cross-work reads, revoke a grant while work is active and verify
   release refusal, and observe independent work-owner acceptance of the
   expected artifact. Do not use a successful resource reconciliation, provider
   callback, or synthetic run as evidence of live isolation or acceptance.

## Activation guards

`sovite activate` and the standalone `sovite reload` apply the same checks, under
the lock that also makes the change:

| Refusal | When | What to do |
| --- | --- | --- |
| `configuration_changed` | `--expected-current` is not the active generation | Observe and compare again; do not retry blindly |
| `precondition_required` | The active installation is enforced or hosted, and `--expected-current` is missing | Supply the generation the change replaces |
| `reorder_only` | Only the order of listed resources differs | Restore the order, or pass `--allow-reorder-only` if it is deliberate |

The order of resources is part of a generation and can carry meaning, so a
reordered bundle is a different generation: activating it blocks queued work and
needs new qualification. The refusal prevents that from happening through
formatting alone. It applies in development mode too.

A refused activation leaves the active generation, jobs and grants unchanged. It
is then recorded in the audit chain, in a separate transaction, as
`configuration.activation_refused` with the actor's role, the requested
generation, and the reason, expected and observed generations. Read it in the
console's audit view or `GET /api/audit`. Role tokens are shared, so the actor
names a role and not a person. If the record cannot be written, the command
fails with the storage error and the configuration is still unchanged. Code that
calls `Platform.activate_bundle` in its own transaction must record its own
refusals.

Not implemented: binding a review to an activation. `--expected-current` proves
only which generation was replaced. Do not describe it as enforced review.

### Upgrading existing installations

No database migration is needed. The first activation of an installation is
unchanged. Development installations need no new option, except for a change that
only reorders resources.

For enforced and hosted installations, an activation without the expected
generation is refused with `precondition_required` (HTTP 428) after the upgrade.
Change automation in this order:

1. Upgrade the control service. Existing `sovite activate GENERATION` calls and
   direct `POST .../activate` requests now fail closed; the active configuration
   keeps running.
2. Upgrade the CLI and add `--expected-current`, or call
   `POST /api/bundles/{generation}/activate-if-current/{expected_current}`. A
   service older than this route answers 404 and changes nothing.

## Failure and rollback

Keep the previous bundle, hosting-envelope snapshot, rendered deployment
binding and infrastructure version. An infrastructure rollback cannot undo
a provider effect, restore a revoked identity, settle work, or automatically
recover deleted state.

For rollback requiring fresh verification, coordinate an exclusive maintenance
window with the activation and grant operators. Observe the current generation,
review and compile the recovery target against the intended hosting envelope,
and confirm the returned generation. Record existing grant holds and their
reasons before establishing the recovery lock. From the installation's administrative
CLI (with its database and operator settings), run:

   ```sh
   sovite recovery-lock --reason "Rollback review required" --include-generation "$TARGET_GENERATION"
   sovite activate "$TARGET_GENERATION" --expected-current "$CURRENT_GENERATION"
   ```

The recovery lock holds the union of active and target grant IDs in one
transaction, including grants absent from the active bundle. Verify the lock's
reported active generation matches the reviewed baseline before activation.
Keep other activation and resume operations suspended throughout maintenance.
If restoring infrastructure requires changing the hosting envelope or database
placement first, quiesce caller ingress and execution services before that
change, keep them quiesced until the recovery lock is established, and verify
the lock against the restored database. In hosted mode, use the authorized
control endpoint for compilation and activation and the installation-side
operator CLI for the recovery lock.

Observe the restored generation, runtime bindings, current qualification,
and inhibited grant states. Existing qualification records are bound to
configuration and runtime identity and can become current again when those
bindings return. Collect fresh evidence when the recovery requires it.
Independently reconcile outstanding work through its owner, retaining original
job/attempt and evidence identity. Resume only individually reviewed grants
through the existing enablement path, leaving prior operational holds in place
unless their owners explicitly authorize release. If authority or isolation
cannot be established, keep admission held.

## Provider adoption decision

Use the existing infrastructure owner and maintained declarative interface
for each selected service. The Anthropic Terraform provider is a candidate
for an installation explicitly choosing Claude Managed Agents; this reference
installation does not select it, provision an account, or assert portability
between providers. A provider-specific adapter earns implementation only when
its selected deployment and missing boundary are concrete. Its desired-state
resources must never become the current authority or acceptance record.
