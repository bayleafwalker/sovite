# Remote operations console CLI

Use `sovite ops` from another host to read and operate the same owner API as the private web console. Supply `SOVITE_CONTROL_URL` as a plain HTTPS origin and `SOVITE_OPERATOR_TOKEN` through the operator's approved secret injection. Supply `SOVITE_CONTROL_CA_FILE` when the service uses a private certificate authority. The client uses normal hostname and certificate verification, an explicit origin, and the operator role. It requires no database, local bundle or worker credentials.

```sh
sovite ops overview
sovite ops recipes
sovite ops jobs --limit 20
sovite ops job JOB_ID
sovite ops submit --grant GRANT --input 'task text' --idempotency-key stable-key
sovite ops submit --grant GRANT --input-file task.txt --idempotency-key stable-key
sovite ops submit --grant GRANT --stdin --idempotency-key stable-key
sovite ops wait JOB_ID --timeout 300
sovite ops result JOB_ID --output result.json
sovite ops route-policies
sovite ops route-policy primary
sovite ops route-policy-history primary --limit 10
sovite ops session-capability
sovite ops sessions
sovite ops session SESSION_ID
```

All responses are JSON owner projections. Session capabilities, current configuration generation, policy revisions, Job IDs, receipt states and refusal codes have the same meaning as in the GUI. A capability unavailable at an installed owner is reported as unavailable. Cross-host native session presence also remains available through the independent AgentOps Workbench fleet controls.

For preview and mutation actions, supply the exact documented API request as `--request FILE.json`. Use the current owner projection when creating the request. Each action has its own fixed endpoint, and the server applies the same revision and authority checks as the browser.

Ad-hoc jobs use the installed operator grant.

- `submit` reads exactly one of `--input`, `--input-file`, or `--stdin` (`--input -` also reads standard input). `--input-file` must name a regular file; for a pipe or a device use `--stdin`. It prints the Job ID, or the complete projection with `--json`. Repeating a request with the same `--idempotency-key` returns the original Job without creating another one. Declare the class of the task data with `--input-class CLASS`. If it is omitted, the owner assumes the most restrictive class and refuses (`class_denied`) a grant that is not cleared for it.
- `wait` polls until the Job is terminal or `--timeout` seconds pass (default 300), retrying failed polls until that deadline. A refused token or an unknown Job (HTTP 401, 403 or 404) ends the wait at once as `indeterminate`. It prints the last projection, with `status` replaced by `timeout` if the Job is still unfinished. When the wait ends on a failed or refused poll it prints only `status: indeterminate` and the `error`. Invalid local configuration (URL, token or Job ID) is refused at once.
- `result` reads only a completed Job, checks the downloaded artifact against its recorded SHA-256 and refuses on a mismatch, then prints it or writes it to `--output FILE`. The output file is owner-only and written atomically. An existing file is not replaced unless `--overwrite` is given. The directory must exist.

Exit codes of `wait`:

| Code | Meaning |
| --- | --- |
| 0 | Completed |
| 1 | Failed or cancelled |
| 2 | Invalid command-line usage, including a negative, infinite or NaN timeout |
| 3 | Blocked, or failed with an uncertain outcome; needs an operator decision |
| 4 | Still unfinished (queued, waiting to retry or running) when the timeout expired |
| 5 | Job state could not be determined, including invalid local configuration |

`submit` and `result` exit 0 on success, 1 on a refusal or failure and 2 on invalid usage.

```sh
sovite ops recipe-preview --request recipe-preview.json
sovite ops recipe-run update-review --request occurrence.json
sovite ops route-policy-save primary --request route-save.json
sovite ops route-policy-preview primary --request route-preview.json
sovite ops session-start --request direct-start.json
sovite ops session-transition SESSION_ID --request attach.json
```

For example, the direct synthetic Sessions owner accepts a start request with `expected_generation`, `profile_revision`, and `idempotency_key` from the exact profile and occurrence. Read the capability first, then use an explicit stable key for the occurrence. Once admitted, the same request may recover the same Job. Use `sovite ops session-resume-start --request resume.json` with the exact existing Job ID and revisions after losing the initiating browser or client. Session transitions use `expected_revision`, `operation`, `idempotency_key`, and a protected input receipt for a turn. See [direct C0 operations](direct-c0.md).

A refusal exits with an HTTP status and a structured owner refusal code where available. A transport failure or invalid mutation response leaves the outcome unconfirmed. Read the owner state before repeating an unchanged idempotent request. The CLI issues one request per invocation. There is a 256 KiB request bound and a 2 MiB response bound, and list actions provide limits where supported by the owner. `sovite ops --help` displays the complete action list.
