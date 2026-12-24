# Native recipient permit profile

`nativePermit.enabled` is opt-in. The default chart keeps the existing native
harness HTTP service on port 8090 and does not create the owner verifier.

## Provisioning

Provision these Secrets before enabling the profile. Helm references them and
never creates credentials or certificates:

| Secret value | Secret keys | Mounted by |
| --- | --- | --- |
| `nativePermit.harnessTokenSecret` (`sovite-native-harness-token`) | `token` | native harness only |
| `nativePermit.permitTokenSecret` (`sovite-native-permit-token`) | `token` | owner control and native harness |
| `nativePermit.harnessTlsSecret` (`sovite-native-harness-tls`) | `tls.crt`, `tls.key` | native harness only |
| `nativePermit.harnessTrustSecret` (`sovite-native-owner-ca`) | `ca.crt` | native harness only; CA for owner verifier |
| `nativePermit.ownerTlsSecret` (`sovite-native-owner-verifier-tls`) | `tls.crt`, `tls.key` | owner verifier sidecar only |
| `nativePermit.ownerTrustSecret` (`sovite-native-harness-ca`) | `ca.crt` | worker only; CA for recipient harness |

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
    api_key_env: SOVITE_HARNESS_TOKEN
    tls_trust: recipient-harness
    capabilities: [native-codex]
```

The chart mounts `nativePermit.ownerTrustSecret` at `/harness-trust/recipient-harness.pem` in the worker. `AdapterRunner` uses that CA as the only trust anchor for this request, with `trust_env=False`. It is not a system-root fallback.

Enable the deployment with values similar to:

```yaml
nativeHarness:
  enabled: true
nativePermit:
  enabled: true
```

Run the normal bundle and values binding validation (`scripts/install_kubernetes.py`
or the caller's `deployment_contract.validate_bindings`) before installation.
It rejects a plaintext URL, non-fenced path, mismatched service port, or missing
recipient trust label. The owner verifier is served at the chart-generated
HTTPS origin on port 8443. Its TLS sidecar accepts only `POST
/internal/native/v1/check`, proxies that exact path to the control process on
loopback, and returns 404 for every other path. The existing owner control
listener and gateway ingress stay on port 8080.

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
existing online lease/fence verifier. The worker receives only the recipient
CA; it receives no permit token or private key. The native CLI process receives
neither the permit token nor TLS settings because its environment is built from
an explicit allowlist.
