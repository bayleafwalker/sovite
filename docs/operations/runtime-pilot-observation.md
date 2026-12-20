# Observe the runtime comparison

Run the observer with a separate read-only identity in the disposable pilot environment. The runner needs no access to Prometheus, snapshot storage or node administration. Keep raw observations in the operator's private evidence store.

## Collect one comparison

Keep both image digests, node shape, probe limits, idle duration and workload fixed. Record the Kubernetes, controller, worker and sandbox versions, policy revision, cache state and scrape cadence. Run one trial at a time. Alternate which backend runs first between repeats. Separate cold and prewarmed experiments. If a scheduled trial never emitted even one event, record the missing attempt in the experiment log and repeat the round with fresh IDs. A stream parser cannot infer a job that never logged.

Capture the exact runner container's [logs](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_logs/) before Job expiry. Use the reviewed lab context and its dedicated kubeconfig. Do not mix sidecar logs or add timestamps or prefixes. Retain the terminal pod condition alongside the receipts.

```sh
umask 077
kubectl --kubeconfig "${LAB_CONFIG:?}" --context "${LAB_CONTEXT:?}" \
  -n sovite-pilot-control logs "${POD:?}" -c runner \
  --timestamps=false --prefix=false > "${POD}.jsonl"
```

Record an empty log or a lost stream as missing evidence, even if Kubernetes reports a completed Job. If cleanup is unknown, stop the sequence and inspect ownership and terminations before proceeding.

## Measure idle cost

Use a cluster-specific Prometheus endpoint with cAdvisor scraping. For each backend measure both the **ready, empty baseline** just before dispatch and the **held population** between the final suspension and the first resume. Use the same length window and include at least five independent scrapes, allowing the last terminated pod's series to disappear. Increase the density hold on both backends, for example to 300 seconds with a 15-second scrape interval. A short hold is useful for functional checks only.

Use [container_memory_rss](https://github.com/google/cadvisor/blob/master/docs/storage/prometheus.md) and aggregate over the dedicated runtime namespaces, including the controller. Check the actual installation for additional namespaces. Count a dedicated database or object store consistently across backends, or record their overhead separately. Exclude the transient runner. This example uses a single Prometheus target per kubelet and one cluster. Verify the scrape labels before collecting.

```sh
# SIG. For Substrate set NS='ate-system|sovite-pilot-pool'.
NS='sovite-pilot-sig|sovite-pilot-controller'
QUERY="sum(container_memory_rss{namespace=~\"$NS\",container!=\"\",container!=\"POD\",metrics_path=\"/metrics/cadvisor\"})"
curl --fail --silent --show-error --config "${PROM_CURL_CONFIG:?}" --get \
  "${PROM_URL:?}/api/v1/query_range" \
  --data-urlencode "query=$QUERY" --data-urlencode "start=${START_UTC:?}" \
  --data-urlencode "end=${END_UTC:?}" --data-urlencode 'step=15s' \
  --output "${WINDOW:?}.json"
python3 - "$WINDOW.json" <<'PY'
import json, statistics, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
if data["status"] != "success" or data.get("warnings"):
    raise ValueError("unreliable query")
series, = data["data"]["result"]
samples = [int(value) for _, value in series["values"]]
if len(samples) < 5 or min(samples) < 0:
    raise ValueError("insufficient RSS samples")
print(round(statistics.median(samples)))
PY
```

Check raw scrape timestamps and `up` before using a [range query](https://prometheus.io/docs/prometheus/latest/querying/api/). Prometheus can repeat a previous sample under its [lookback rules](https://prometheus.io/docs/prometheus/latest/querying/basics/). Discard incomplete windows. Report both absolute RSS and change from baseline. A warm pool can have near-zero incremental RSS while carrying a considerable fixed cost. Record scheduler reservations separately from RSS. Shared worker totals cannot identify an individual actor's usage.

For a **dedicated** S3-compatible snapshot bucket, record the current object byte count before dispatch and during the same hold. The observer only needs listing permission. Validate pagination and wait for a stable count. With a configured read-only CLI profile, use the [paginated listing](https://docs.aws.amazon.com/cli/latest/reference/s3api/list-objects-v2.html).

```sh
aws --profile "${OBSERVER_PROFILE:?}" --endpoint-url "${SNAPSHOT_ENDPOINT:?}" \
  s3api list-objects-v2 --bucket "${LAB_BUCKET:?}" \
  --query 'sum(Contents[].Size || `[]`)' --output json
```

This excludes retained versions, unfinished uploads, local staging and replication. On SIG record zero only if the installed profile has no snapshot or persistent volume and the observation confirms it. Leave unknown fields absent.

## Witness a worker loss

Only an operator may arrange a disruption on a disposable worker. Ensure the observer, runner and control plane remain available. Record the **active backing pod UID** before disruption. For SIG follow the claim to its bound sandbox and guest pod. For Substrate use the worker owning the actor, recording the assignment and pod UID. During `awaiting_disruption` independently observe the loss of that pod, for example through a timestamped watch and control-plane event. Capture the different replacement pod UID and verify its relationship to the original session. Never count an unrelated pod restart, intentional suspend or a normal placement change as a worker loss. Record the mechanism separately. Pod loss alone establishes nothing about hard node failure.

The witness time must lie strictly inside the runner's `awaiting_disruption` to `resuming` interval. Synchronize clocks. The replacement can become ready later. Preserve observed failure and missing reassignment as failures or inconclusive outcomes. The report retains the original runner status even when a witness is present. For revocation, keep both the revoked and denied events for the same session. A contradictory resume or release invalidates the result.

## Preserve the planned pairs

For a decision campaign, prepare a round sheet **before** running the
first Job. Make one array element per planned round. Each element must
contain every selected case, with a slot for each backend. Start with
null slots. As each suspended Job is reviewed, enter its Kubernetes UID
from the issued permit before launch. Archive each revision with the
review and the logs. A missing log leaves the recorded UID in place. If
the Job was never created, retain the null. Add a new round for a retry.

Here is a two-round example for `--case density` with invented IDs. In
the first round no Substrate Job was created. Its absent measurement
cannot be replaced by the second round's trial.

```json
{
  "schema": "sovite.pilot-rounds/v1",
  "rounds": [
    {"density": {"sig": "00000000-0000-4000-8000-000000000001", "substrate": null}},
    {"density": {"sig": "00000000-0000-4000-8000-000000000002", "substrate": "00000000-0000-4000-8000-000000000003"}}
  ]
}
```

```sh
python -m sovite.runtime_pilot.report --case density --rounds rounds.json \
  --observations density-observations.jsonl trials/*.jsonl > report.json
```

In this mode the first event for each trial must be `started` with
`identity` equal to `job/<uid>`. Duplicate starts, unplanned Jobs,
reused UIDs and reassigned case or backend fail validation. A missing or
unfinished round counts as unpaired and forces exit 1. Complete pairs
from other rounds still contribute to the medians. A failed or unwitnessed
pair is excluded. Empty logs are valid missing evidence in this mode.
Each case records the UID and trial assignment for every round. Compare
`rounds_sha256` to the final archived sheet. A sheet and runner log are
correlation evidence supplied by the operator. They cannot establish
authenticity or detect rounds removed from both inputs. Verify the review
history, actual pod owner and image identities independently.

## Join the streams

Make one optional `sovite.pilot-observation/v1` JSON line per trial. Include the SHA-256 of the separately retained raw observation bundle. Use a pair of integer byte counts for each resource measured. Use the three disruption fields together, only for worker loss. The following lines illustrate the format with invented values.

```jsonl
{"schema":"sovite.pilot-observation/v1","trial":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","artifact_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","baseline_rss_bytes":105000000,"idle_rss_bytes":114000000,"snapshot_before_bytes":0,"snapshot_idle_bytes":580000}
{"schema":"sovite.pilot-observation/v1","trial":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","artifact_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","worker_loss_at":"2026-12-20T08:01:00+00:00","original_uid":"a1","replacement_uid":"b2"}
```

These are unsigned operator attestations. The digest is a reference. Verify it and the raw evidence independently. The report checks shape, identity and timing. It grants no permissions and writes no qualification records.

```sh
python -m sovite.runtime_pilot.report --case density \
  --observations density-observations.jsonl sig-density.jsonl substrate-density.jsonl
python -m sovite.runtime_pilot.report --observations observations.jsonl \
  trials/*.jsonl > report.json
```

Default scope covers six cases including five dormant sessions for `density`. Run the optional twenty-session stress cohort separately with `--case density-20`. Repeat `--case` to narrow the expected scope and supply only those streams. Include failed trials. Without a round sheet, the legacy diagnostic mode pairs trials by start order within each backend. An open event stream suppresses all pairs for that case. Entirely missing logs can shift subsequent pairs in this mode. Use the reviewed round sheet for repeated comparisons.

Each trial contributes its own median latency and, where applicable, the proportion of sessions retaining memory and scratch. Within eligible pairs the signed difference is Substrate minus SIG. The median of differences can differ from the difference of medians. A missing resource measurement on either side removes only that pair for that metric. A null median with zero pairs means no comparison.

Exit 0 means the supplied streams cover the selected executions, including a timed operator witness for each successful worker-loss exercise. Exit 1 means missing, unpaired, failed or inconclusive execution evidence. Exit 2 means invalid input. Check metric denominators separately, especially when resource observations are missing. No exit code selects a winner or demonstrates production readiness.
