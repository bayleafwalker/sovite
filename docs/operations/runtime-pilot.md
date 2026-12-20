# Operate a runtime comparison

Use this [design](../runtime-pilot.md) with the site's separate disposable
lab runbook. No installation, migration, live account, model or cluster
is required for the local suite. Run from a Sovite checkout under Python
3.12. The CLI uses the standard library. The runner image adds grpcurl.

## Validate offline

```bash
python -m unittest discover -s tests -p 'test_runtime_pilot*.py' -v
guest="registry.invalid/pilot/probe@sha256:$(printf 'a%.0s' {1..64})"
runner="registry.invalid/pilot/runner@sha256:$(printf 'b%.0s' {1..64})"
python -m sovite.runtime_pilot plan --case density --backend sig \
    --guest-image "$guest" --runner-image "$runner" --idle-seconds 300
```

The example digests are synthetic. Expect a disabled JSON plan with a blank
Job UID and zero expiry. Planning never opens the network. The installed
command is `sovite-runtime-pilot`. Use `--backend substrate` for the
alternative. `run` requires `--execute`, a matching permit and an appropriate
lab identity. Passing arguments alone cannot commission a backend.

Run the wider Sovite test and deployment checks in the normal development
environment before accepting a release. The focused suite uses simulated
Kubernetes and gRPC responses plus an actual loopback HTTP guest. It
provides no measured runtime comparison.

## Build identical inputs once

Use an approved Linux amd64 builder with BuildKit. Supply a reviewed
digest-pinned Python 3.12 Debian slim base and separate lab registry
destinations. The tools stage downloads only the pinned grpcurl 1.9.4 archive
and v1.1.0 API descriptor, verifies both checksums and asks the binary to
describe the service at build time. The guest target contains only the
workload on top of the base. The runner target contains the two drivers.

```bash
set -euo pipefail
[[ "${PYTHON_IMAGE:?}" =~ @sha256:[0-9a-f]{64}$ ]]
for target in guest runner; do
  docker buildx build --platform linux/amd64 --target "$target" \
    --build-arg PYTHON_IMAGE="$PYTHON_IMAGE" \
    --file deploy/runtime-pilot/Dockerfile --metadata-file "$target.build.json" \
    --tag "${PILOT_REGISTRY:?}/$target:${BUILD_ID:?}" --push .
  digest=$(jq -er '."containerimage.digest"' "$target.build.json")
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
  printf '%s/%s@%s\\n' "$PILOT_REGISTRY" "$target" "$digest"
done
```

Only publish to a registry authorized for your lab. Retain the source
commit, base digest, build records and verified manifests. Use the same
two resulting references in all trials. Pin the runtime operator images
and controller versions separately. Check the target cluster, credentials,
admission and isolation before distributing any permit.

## Site interface

The private deployment repository owns concrete resources, identity and
activation. Generate its inactive bundle for the chosen backend. The only
application commands in a Job are the runner entrypoint and arguments
of this form.

```bash
python -m sovite.runtime_pilot run --backend substrate --case overnight \
  --guest-image "${GUEST:?}" --runner-image "${RUNNER:?}" --execute
```

The Kubernetes Job starts suspended. Its trusted operator issues
`/var/run/pilot/permit.json` through a read-only ConfigMap projection, with
exactly the fields of the dry plan, `enabled` set true, `job_uid` equal to
the new Job UID, and `expires_at` set to integer Unix seconds at most the hold
plus 10800 seconds ahead. Downward API supplies `PILOT_JOB_UID` from the
controller UID label. A stale, shortened, extended, disabled, malformed or
missing permit aborts an admitted run when observed. Restrict changes to
the workload, namespace, label, images, permit and projected identities.

| Backend | Runner identity | Target |
| --- | --- | --- |
| sig | Projected Kubernetes token and CA at the standard ServiceAccount location | One installed `sovite-probe` template and pool in `sovite-pilot-sig`, gVisor RuntimeClass `sovite-pilot-gvisor`, cluster.local service DNS |
| substrate | Projected combined key/certificate at `/var/run/ate/credential-bundle.pem`, service CA at `/var/run/ate/ca.crt` | `sovite-pilot/sovite-probe-v1`, pool `sovite-pilot` in `sovite-pilot-pool`, Control via mTLS 443 and mTLS router CONNECT 8444 |

Bootstrap the pinned standalone Substrate charts without kagent management.
The relevant control schema is identical between the two upstream v1.1.0
repositories. Validate the installed template and test authenticated and
rejected CONNECT requests. Verify on SIG that admission permits only the
specified claim and operating mode changes. The pilot has no manual
kubeconfig overrides, impersonation flag or public endpoint.

## Run order and evidence

1. Run `repository`, then `service` on each arm. Confirm the workload executed,
   every session closed, the Job did not duplicate, and an empty lab has no
   outstanding objects. Repeat after any installation change.
2. Run `revocation`. Require both refusal events and independent absence of
   subsequent guest calls. Separately withdraw the site permit during an
   overnight smoke run. Expect `failed` and `inhibited` after projection.
   Record observed delay and check cleanup even if no receipt arrives.
3. Run `overnight` first with a short matching hold, then without an override
   for eight hours. Keep those cohorts separate. Run `density` with
   `--idle-seconds 300` or longer for real sampling. A default 15-second
   density hold is intended for a quick functional check. Use five sessions
   for `density` and explicitly select `density-20` only for separate stress trials.
4. Run `worker-loss` last. The default 120 seconds is an operator window,
   not a fault injector. Follow the [independent observation procedure](runtime-pilot-observation.md).
   Never stop a node or delete a worker from the runner.
5. Export the complete JSONL stream and terminal Pod state before cleanup.
   Join with the external observations and archive all failed attempts.
   A runner exit of 0 includes an unwitnessed worker-loss window. The
   offline report retains it as inconclusive without a separate witness.
   Exit 1 denotes trial failure. Exit 2 indicates invalid arguments or
   preflight inhibition. A missing final receipt denotes uncertain execution.

```bash
python -m sovite.runtime_pilot.report --case repository \
  sig-repository.jsonl substrate-repository.jsonl
python -m sovite.runtime_pilot.report --observations measurements.jsonl \
  trials/*.jsonl > comparison.json
```

## Inhibition and rollback

Disable the permit first, block new launches and watch for cleanup. A
projected update takes time. Revoke runner permissions and terminate the
observed connections independently if immediate containment is necessary.
Never give the guest a credential for cleanup. For an interrupted or lost
response compare the intended locator from `allocating`, subsequent
`identity@uid` events and audit trail against the current owner. Confirm the
original UID before removing anything. Preserve ambiguous resources for
reconciliation. Check SIG expiry and foreground deletion or deduplicate the
actor through the management API. Examine retained versions and incomplete
uploads in the dedicated snapshot store.

Retire the lab and its accounts only after closure and evidence retention
are verified. There is no default-runner cutover or production state to
reverse. To remove the feature from source, revert the pilot change and
rebuild development artifacts. Reverting code alone cannot stop a live Job.
