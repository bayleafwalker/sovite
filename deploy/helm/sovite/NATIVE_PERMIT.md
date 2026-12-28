# Native recipient permit profile

`nativePermit.enabled` is opt-in. The default chart keeps the existing native
harness HTTP service on port 8090 and does not create the owner verifier. The
opt-in profile currently serves disposable development-mode C0 qualification
with fresh synthetic credentials and no mounted workspace. Protected inputs
require an independently qualified execution boundary separating recipient
TLS and permit authority from untrusted native commands.

## Provisioning

Provision these Secrets before enabling the profile. Helm references them and
never creates credentials or certificates:

| Secret value | Secret keys | Mounted by |
| --- | --- | --- |
| `nativePermit.harnessTokenSecret` (`sovite-native-harness-token`) | `token` | native harness and local worker |
| `nativePermit.permitTokenSecret` (`sovite-native-permit-token`) | `token` | owner control and native harness |
| `nativePermit.harnessTlsSecret` (`sovite-native-harness-tls`) | `tls.crt`, `tls.key` | native harness only |
| `nativePermit.harnessTrustSecret` (`sovite-native-owner-ca`) | `ca.crt` | native harness only; CA for owner verifier |
| `nativePermit.ownerTlsSecret` (`sovite-native-owner-verifier-tls`) | `tls.crt`, `tls.key` | owner verifier sidecar only |
| `nativePermit.ownerTrustSecret` (`sovite-native-harness-ca`) | `ca.crt` | worker only; CA for recipient harness |

Each of the six Secrets must have a distinct name separate from `runtimeSecret`.
Use separate, pre-provisioned material for each row. The harness TLS certificate
must contain the SAN
`sovite-native-harness.<release-namespace>.svc.cluster.local`; the owner
verifier certificate must contain
`sovite-control.<release-namespace>.svc.cluster.local`. With a non-default
`fullnameOverride`, use the resulting `<fullname>-native-harness` and
`<fullname>-control` service names. The dedicated permit token must satisfy the
application's 32 character minimum and must differ from the harness bearer.

## Bundle and chart configuration

Bind the native agent's HTTP harness to the fixed recipient route and declare
the mounted trust file:

```yaml
harnesses:
  - id: native-recipient
    kind: agent-http
    endpoint: https://sovite-native-harness.sovite.svc.cluster.local:8443/run-fenced
    cancel_endpoint: https://sovite-native-harness.sovite.svc.cluster.local:8443/cancel
    api_key_env: SOVITE_HARNESS_TOKEN
    tls_trust: recipient-harness
    capabilities: [native-codex]
```

The chart mounts `nativePermit.ownerTrustSecret` at
`/harness-trust/recipient-harness.pem` in the worker. `AdapterRunner` uses that
CA as the only trust anchor for this request, with `trust_env=False`.

Enable the deployment with values similar to:

```yaml
nativeHarness:
  enabled: true
nativePermit:
  enabled: true
```

Run the normal bundle and values binding validation (`scripts/install_kubernetes.py`
or the caller's `deployment_contract.validate_bindings`) before installation.
It rejects a plaintext URL, non-fenced path, mismatched service port, missing
recipient trust label, or a cancellation endpoint outside the exact enrolled
origin and `/cancel` path. The owner verifier is served at the chart-generated
HTTPS origin on port 8443. Its TLS sidecar proxies only
`POST /internal/native/v1/check` to the control process on loopback. Apart from
its readiness/liveness `/healthz`, the verifier refuses other paths, query
strings, and non-POST methods for the permit route. It runs nginx directly as
UID/GID 10001 with a read-only root filesystem and writable `/tmp` for its PID
and temporary files. The existing owner control listener and gateway ingress
stay on port 8080.

## Checks and boundaries

Render the legacy and opt-in manifests and lint the chart:

```bash
helm template sovite deploy/helm/sovite -n sovite
helm template sovite deploy/helm/sovite -n sovite \
  --set nativeHarness.enabled=true --set nativePermit.enabled=true
helm lint deploy/helm/sovite
```

NetworkPolicy permits worker-to-recipient HTTPS and recipient-to-owner verifier
HTTPS using the chart's exact component selectors. The owner check uses the
existing online lease/fence verifier. The local worker receives the dedicated
harness bearer and pinned recipient CA. The permit token and TLS private keys
are confined to the recipient and owner components that require them. The same
CA and enrolled HTTPS origin apply to dispatch and best-effort cancellation.
The native CLI process uses an explicit credential environment allowlist.
The site canary observed that the same-UID recipient process could read the
TLS key and the parent permit environment. The Codex command sandbox failed
to mount proc, so command-level credential denial was not established. The
chart, deployment validator and recipient fail closed for protected classes
or workspaces in this profile. Use fresh synthetic credentials only.
The Cilium exact service DNS configuration uses `ndots:1` on the native pod.
An actual site C0 run completed after that correction; a real owner-verifier
network partition blocked running and queued jobs, disconnected the inert
provider and produced zero queued provider calls.

The released `agent-http-v1` external lease recipe lacks a recipient trust
field. The native permit profile therefore refuses the bundled remote worker.
The lease owner also refuses remote reservation and start of pinned harness
recipes. Existing remote peers with unpinned legacy recipes retain their
separate execution path. A future remote profile requires an explicitly
versioned pinned-trust contract and its own qualification.
