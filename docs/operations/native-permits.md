# Verify the native recipient before admitting work

This opt-in path addresses a specific failure mode. A worker can lose its
lease while an HTTP request waits behind another job, while the CLI runs,
or while a completed response sits in the harness ledger. Closing the
connection cannot undo a dispatch. A worker-side check alone leaves all
three cases open.

Only a disposable, single-replica native harness with a private ledger is
in scope. Keep the existing shutdown procedure available. The comparison
drivers and a restored session have no rights to use this endpoint.

## What changes with the profile

1. Configure the fixed native agent's existing agent-http endpoint with
   the exact path `/run-fenced` and `api_key_env: SOVITE_HARNESS_TOKEN`.
   Use an authenticated encrypted service path for both run and cancel.
   An HTTP service address requires independent transport protection.
   Keep the same agent, unique enabled grant, private execution pool and
   no tool bindings. Qualify the resulting new configuration generation.
2. On the owner and that harness only, supply the same new
   `SOVITE_NATIVE_PERMIT_TOKEN` from the secret manager. Use 32 random
   bytes encoded as hex. The owner registers `POST /internal/native/v1/check`
   only when configured. The token grants a yes/no check on a bound
   attempt. It cannot pull, start, extend, cancel or complete work.
   Never reuse a harness, worker, caller, provider or admin secret.
3. On the harness set `SOVITE_NATIVE_PERMIT_ORIGIN` to the private HTTPS
   origin, for example `https://permit.internal.invalid`. The client appends
   the fixed path. Set `SOVITE_NATIVE_PERMIT_CA` to a mounted private CA
   file if system trust is insufficient. Verify the service name.
   No redirects or environment proxy. Expose only this method and path at
   an authenticated internal proxy. Deny direct owner, database, artifact,
   Kubernetes and external caller routes. Exclude headers and bodies from
   logging. Do not mount execution credentials in the recipient.
4. Keep a single ASGI process, replica and persistent ledger per agent
   binding. Reject multi-writer startup and overlapping rollouts at the
   site. Preserve the ledger on restart. The worker receives no permit
   credential. It uses its existing execution fence, without changing
   the remote agent-http-v1 recipe or the four-field run body.

The path selects the protocol. A configured harness serves just one run
path. An older recipient has no guarded route, and a legacy worker has no
valid proof. The old `/run` profile has no online recipient checks.
Removing verifier configuration from a guarded installation makes startup
fail. Do not redirect either path to the other.

## Authorization and failure semantics

The worker computes a domain-separated HMAC of the canonical run request
digest under the captured attempt fence. The harness independently hashes
the received body. It sends task ID, proof, digest and a fresh random nonce
to the owner. A digest of the body and proof binds the private ledger entry
to one attempt. Reusing the task ID with a different attempt cannot return
the old result. A nonce ties each reply to one check. Treat a captured proof
as sensitive for the lifetime of the attempt.

The owner serializes with admission and revocation. It reconstructs the
request and checks the started owner, current generation, lease and deadline,
recipe, grant, qualification and execution binding. It never renews the
lease. The response lifetime is at most three seconds, capped by both owner
deadlines. The recipient counts from before the call, refreshes halfway
through the remaining lifetime, and limits each call to one second and
the prior running permit's remaining life. It checks at admission including
cached reads, again after queueing and before releasing a fresh result.

After possible dispatch, a failed check, cancellation or ambiguous delivery
requires independent reconciliation. The harness cancels and awaits the
child. The worker or expiry recovery holds the attempt as uncertain.
An unstarted reservation can still be reclaimed. Do not treat cancellation
as evidence of no effects. The owner separately authorizes result release.

Three seconds bounds local permission on a progressing clock. It does
not bound process death. Scheduling stalls, process suspension, termination
grace, escaped descendants and already accepted upstream calls remain
outside the guarantee. The native process path sends TERM and can wait up
to three more seconds before KILL. This pilot assumes a trusted harness
and worker, isolated from guest-controlled processes and secrets. Verify
that assumption at installation, including process visibility. A captured
memory image cannot serve as authority. Never restore the verifier or
worker journal into a guest. Recheck each protected effect at its owner.

## Qualification and rollback

Run the following from the source checkout with test dependencies installed.

```sh
python -m pytest -q tests/test_remote_dispatch_revocation.py tests/test_native_permit_*.py
```

In a disposable private installation, submit a synthetic task and inspect
the outer worker, recipient PID group and owner records independently.
Block a second task at the semaphore and inhibit it before release. Cut the
verifier route during a long child, then restore it after the permit expires.
Repeat with a superseded fence, expired lease, wrong trust root, missing
credential and response lost after completion. Attempt a cached read after
restart. Record time to refusal and process exit separately. Require no
new child after a denied start, no stale result, no automatic retry after a
possible dispatch and no new provider call after shutdown. Inspect actual
egress including the ordinary inference route. Keep endpoint exposure and
resource effects closed until those independent gates have passed.

To stop, inhibit the grant, close ingress, stop the worker and scale the
recipient to zero using the site's persistent reconciliation override.
Verify no process or outbound calls remain. Preserve the ledger, owner rows
and external evidence. Reconcile unresolved attempts before any new work.
Revoke the dedicated credential and remove the private route. Revert the
versioned configuration and image as a unit with the grant inhibited.
Do not resume through the old route as an automatic fallback.
