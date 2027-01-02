# Operating Sovite Platform

The installed platform is the unit of assessment: the console, control API, durable queue, independent workers, classified results, scoped result access, authority controls, qualification records and recovery behavior operate together. The synthetic profile exercises that entire workflow with labeled synthetic inference. The Ollama and native profiles use actual serving and harness processes. Production authority is enabled only for a concrete deployment whose evidence applies to its current generation and runtime binding.

## Installation profiles

| Profile | Processes and persistence | Intended use |
|---|---|---|
| Local | Full API and console, independent worker, SQLite, filesystem artifacts | Run and inspect the platform without container or cluster prerequisites. Inference is explicitly synthetic. |
| Compose | Full API/console and worker, PostgreSQL, Garage, Ollama, separate model staging network; optional isolated native Codex service | Provision the complete installation on one private host and replace infrastructure bindings deliberately. |
| Kubernetes | Helm-managed workloads, persistent claims, probes, service identities, ingress, default-deny networking, exact DNS allowances, optional namespaced diagnostic RBAC | Integrate the platform with a private cluster and standard configuration delivery. |

The bundled PostgreSQL and Garage instances have persistent storage but one replica. Their failure tolerance follows that topology. Use separately operated PostgreSQL and S3 services when the site's recovery and availability objectives require redundancy; the control/worker interfaces stay the same.

## Start the local installation

From the repository root:

```bash
python3 scripts/local_platform.py init
python3 scripts/local_platform.py start
python3 scripts/local_platform.py status
```

The installer creates an isolated Python environment, installs the locked dependencies and package, creates distinct operator/caller credentials, initializes durable state, runs the synthetic assessment and signs that assessment for the local generation. The console is at `http://127.0.0.1:8080`. Read the operator token from `.state/local/installation.json` when signing in; it is not printed or placed in browser localStorage. Use `init --port 8083` for an alternate port. An already provisioned virtual environment can be selected with `--venv PATH --skip-dependencies`.

`python3 scripts/local_platform.py stop` stops the managed worker and API while preserving their database and artifacts. PID start-time checks avoid signaling an unrelated process after PID reuse. Runtime logs are kept in `.state/local/`; they belong inside the private operating boundary.

If setup is interrupted, `python3 scripts/local_platform.py init --resume` completes assessment and qualification using the original credentials, signing identity and durable state. A partial signing key pair causes an explicit failure. Repeated assessment records are preserved. The signing key path is supplied only to key generation and qualification commands, rather than being passed to the long-running API or worker.

## Provision the Compose installation

Install Docker with the Compose plugin, then run:

```bash
python3 scripts/installation.py compose-init --profile demo
python3 scripts/installation.py build
python3 scripts/installation.py keys-init
python3 scripts/installation.py up
python3 scripts/installation.py assess-synthetic .state/evidence/initial.json
python3 scripts/installation.py qualify .state/evidence/initial.json --profile local
python3 scripts/installation.py health
```

Initialization writes private credentials to `.env` without printing them. Existing configuration is preserved rather than silently overwritten. API and worker containers receive public qualification keys; only the short-lived signing command mounts the private key. Initial dispatch remains blocked until the current configuration and runtime binding have a valid qualification record.

For local inference, select `--profile ollama` when initializing a fresh installation. Set `SOVITE_STAGE_MODEL` to the approved model tag, then run `python3 scripts/installation.py stage-model`. Model staging stops the inference process, worker and any provisioned native service, downloads into the model volume through a separate staging network, and restarts only services that were previously running. The inference service itself remains on an internal network with cloud features disabled. Resolve the actual model identity and collect the appropriate deployment evidence before qualification. The built-in synthetic assessment deliberately rejects real model profiles.

The Ollama initializer selects the native Codex overlay automatically and persists `SOVITE_COMPOSE_OVERRIDES=deploy/compose/native-codex.yaml` in `.env`; later build/up/backup commands reload that selection. The demo initializer selects no native service. The variable accepts multiple files separated by the host's path separator. Add `deploy/compose/gpu.yaml` to the saved selection when the host has the NVIDIA container runtime and a suitable GPU. An explicitly set shell variable overrides the saved selection, including an intentionally empty value. The native service has its own private ledger and scratch volume and a fixed agent identity. It receives its service token and model/tool bindings, not database, object-store or operator credentials. No host Docker socket, general host filesystem or ambient cloud credentials are mounted.

On Kubernetes, Codex's read-only sandbox works only with `nativeHarness.sandbox.userNamespace: true` and `seccompLocalhostProfile` naming `deploy/seccomp/sovite-codex-sandbox.json` installed on every node that can run the harness, under the kubelet seccomp root (for example `profiles/sovite-codex-sandbox.json`). Without them every Codex command fails at `bwrap`, and the agent cannot read its workspace. The native-codex image uses the `bwrap` shipped with Codex; do not add Debian's. See the security model for the trade-off.

### Provide approved native input files

By default, native execution receives a task and isolated scratch space. To inspect files, stage a task-specific directory containing the approved source snapshot, then initialize with `--profile ollama --workspace /absolute/path/to/review-input`. The installer saves that path, selects `deploy/compose/native-workspace.yaml`, and mounts it read-only at `/workspace/input`. The source directory must already exist; Compose is instructed not to create a missing bind source. Use a staged source snapshot or explicitly selected input files, leaving the platform's credentials, state and signing keys outside it. For example, a source repository can be staged from a reviewed commit using standard Git tooling:

```bash
mkdir -p workspaces/review-input
git -C /path/to/source archive --format=tar --output=/absolute/path/to/review-input.tar REVIEWED_COMMIT
tar -xf /absolute/path/to/review-input.tar -C workspaces/review-input
python3 scripts/installation.py compose-init --profile ollama --workspace workspaces/review-input
```

For an existing installation, add the workspace overlay to the saved overlay list and set `SOVITE_NATIVE_WORKSPACE_SOURCE` to the approved input directory. Reconcile the native service after changing the mount. The adapter receives `SOVITE_NATIVE_WORKSPACE=/workspace/input`. Its writable execution ledger remains in `native-harness-state`, separate from this input. File access still depends on the chosen native sandbox, model and installed host being compatible; readiness alone does not establish that compatibility.

The console port is bound to loopback by default. Put a private TLS gateway in front of it for remote access, set the exact public origin and enable secure cookies. The Compose network arrangement is useful isolation between services; it is not advertised as the same evidence as a qualified cluster's Cilium/DNS policy.

### Optional native Claude and OpenCode tool images

The Dockerfile also supports the explicit `native-claude` and `native-opencode`
worker image targets. They consume one independently reviewed Nix tool-only
OCI supply image pinned by its complete repository digest. The tool supply
must include the Nix store closure, `/bin/sovite-native-tool`, and
`/share/sovite/native-tool-supply.json` using `sovite.native-tool-supply/v1`.
The manifest binds the exact harness kind, version, Nix package root, executable
and raw ELF payload paths and SHA-256 digests, and the closure registration
SHA-256 reference. The build independently hashes the installed executable and
payload, validates the source link and package layout, and retains the manifest.
The OCI digest binds the complete input image. Review the Nix closure and its
registration evidence with the supply artifact before choosing that digest.

For example, set `NATIVE_TOOL_IMAGE` to the independently reviewed digest-pinned
supply and `NATIVE_TOOL_VERSION` to its exact version. Preflight the reference
before starting Docker's image resolver, then build the matching target.

```bash
python3 deploy/native_tool_supply.py validate-image "$NATIVE_TOOL_IMAGE" &&
  docker build --target native-claude \
  --build-arg NATIVE_TOOL_IMAGE="$NATIVE_TOOL_IMAGE" \
  --build-arg NATIVE_TOOL_VERSION="$NATIVE_TOOL_VERSION" \
  --tag sovite-native-claude:reviewed .
```

Use `--target native-opencode` with the separately reviewed OpenCode supply.
Each build installs only its own command (`claude` or `opencode`) and verifies
its exact version with a fresh temporary home, an explicit environment, no
account credential, and build-time network disabled. The resulting image runs
as the existing platform UID and carries the supply image/version labels and
manifest at `/usr/local/share/sovite/native-tool-supply.json`.
Deploy it through the existing fixed `sovite.harness_api:create_app` recipient
configuration for the corresponding harness kind. Its readiness endpoint
checks the binary and fixed configuration. Account enrollment, provider
requests, workspace access, native permit revocation and guest/supervisor
isolation all require independent deployment qualification before production
use. The default runtime and native Codex stages do not depend on these
optional supply stages.

## Provision Kubernetes

Use `config/platform.kubernetes.yaml` with `deploy/examples/reference-values.yaml` for the complete reference profile. The reference enables the isolated native service and namespaced Kubernetes diagnostics. The site's values must supply the actual API server CIDRs, published control/native image references, private HTTPS origin, gateway selectors and storage classes where necessary. The empty API CIDR list intentionally fails rendering until the target is bound; the installer never guesses a production API address or grants cluster-admin.

Service names with `fullnameOverride: sovite` are `sovite-control:8080`, `sovite-ollama:11434`, `sovite-native-harness:8090`, `sovite-postgres:5432` and `sovite-garage:3900`. The supplied bundle expects the `sovite` namespace. Keep bundle destinations, service names, RBAC namespace and network declarations aligned.

This reference chart provisions one configured Kubernetes worker pool and one optional native service with one fixed agent identity per release. Every enabled grant in that release must use the provisioned pool. The installer rejects a local compute declaration in a Kubernetes installation. The core compute references and HTTP service contracts allow additional deployments to be integrated, but this release does not contain a generic controller that reconciles arbitrary compute or harness packages.

Use a Python environment with the locked dependencies and Sovite package installed for Helm operations. The local bootstrap already creates this environment; an independent operator workstation can prepare it without starting a platform:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation .
.venv/bin/python scripts/installation.py credentials-init --bundle config/platform.kubernetes.yaml --origin https://sovite.example.internal
.venv/bin/python scripts/installation.py keys-init --local
.venv/bin/python scripts/installation.py kubernetes-secret .state/runtime-kubernetes.json
```

The credential initializer preserves an existing `.env`; reuse existing managed credentials deliberately instead of generating a second identity. `keys-init --local` creates the offline Ed25519 key pair without Docker. Keep the private key in operator custody. The renderer reads only the specifically declared public key filenames.

```bash
.venv/bin/python scripts/install_kubernetes.py --context YOUR_CONTEXT --namespace sovite --bundle config/platform.kubernetes.yaml --values deploy/examples/reference-values.yaml --values site.values.yaml --trust-dir .state/trust --render-only --render-output release.rendered.yaml
.venv/bin/python scripts/install_kubernetes.py --context YOUR_CONTEXT --namespace sovite --bundle config/platform.kubernetes.yaml --values deploy/examples/reference-values.yaml --values site.values.yaml --runtime-env .state/runtime-kubernetes.json --trust-dir .state/trust --render-output release.rendered.yaml
```

`--render-only` produces four artifacts without reading credentials or contacting the cluster: the complete reviewed YAML, merged `release.rendered.effective-values.yaml`, a `release.rendered.prerequisites.yaml` containing the namespace and public configuration/trust, and `release.rendered.review.json`. The review includes the actual bundle and Ed25519 public keys, all workload/network resources and required Secret references. It never contains the Secret's values.

The renderer computes a deterministic `deploymentBinding` from the canonical rendered resources, bundle generation, merged public values, chart file hashes, context, release and namespace. It normalizes only the fingerprint's self-reference. The chart injects the same `SOVITE_DEPLOYMENT_BINDING` into the control and worker environments. Changing network policy, image placement, public trust or another bound input changes the binding and invalidates previous qualification through the runtime settings fingerprint. An unchanged render has an unchanged binding. The installer also verifies that chart files and effective values have not changed before applying them.

Binding checks require identical bundle/deployment modes, matching pool and namespace, provisioned model/native endpoints, a consistent fixed native identity, correctly scoped tool RBAC, and matching state endpoints. Enforced harness digests must equal the deployed runtime/native image digests. An enabled grant that references a disabled service is rejected. External in-cluster model, harness and tool services require explicit `networkPolicy.modelPeers`, `harnessPeers` or `toolPeers` entries, each with exact hosts, namespace and pod selectors, and TCP ports. Those entries generate both network allowances and finite DNS queries. A model or harness served outside the cluster uses a `modelPeers` or `harnessPeers` entry with exact host CIDRs (`/32` or `/128`) instead of selectors; its hosts must be the IP literals inside those CIDRs, because a name could resolve elsewhere, and it generates no DNS allowance. A model's `api_key_env` must be listed in `modelCredentials`, which injects that key from the runtime Secret into the worker and native harness. A model host outside the cluster must be reached over HTTPS. A self-signed or private certificate is pinned by name in `modelTrust` and selected with the model's `tls_trust`; that model then trusts only that certificate, in both the bounded adapter and the native Codex CLI (`CODEX_CA_CERTIFICATE`).

Applying requires an explicit context, an existing Cilium policy CRD, runtime credentials and the public trust files. When Kubernetes tools are enabled, the installer reads the selected cluster's `kubernetes` EndpointSlices and requires the configured API CIDRs to be exact `/32` or `/128` host addresses matching the observed endpoints and TCP port. Empty, broad or mismatched allowances fail before mutation. The installer delivers prerequisites and the runtime Secret, then waits for Helm reconciliation. Enforced mode requires digest references, HTTPS, secure cookies, qualification and the strict network profile, along with an enforced bundle containing actual runtime identities. Manifest binding records desired deployment state; live CNI behavior, admission controls, mutable cluster state and task competence still require deployment evidence.

Model weights must be staged into the Ollama PVC or supplied using `ollama.existingClaim`. The runtime does not have an Internet registry exception. Stop inference and jobs while replacing a mutable model cache, verify its resulting digest, and qualify the new binding before activating grants. External tool services remain their owner's responsibility: include argument sensitivity, tool result classification, endpoint identity and the tool service's own egress controls in the deployment evidence.

To provide native input files on Kubernetes, populate a separate approved PVC using the site's normal staging Job or artifact delivery mechanism, then set `nativeHarness.workspace.existingClaim` to that claim. An optional `nativeHarness.workspace.subPath` selects the staged snapshot directory. The chart mounts the selected content at `/workspace/input` with both the PVC and container mount marked read-only and sets `SOVITE_NATIVE_WORKSPACE` accordingly. It creates no `hostPath` and does not create an input PVC implicitly. The separately provisioned native ledger claim stays writable. Choose a storage access mode compatible with the staging and reader placement; complete staging before reconciling the native reader.

For GitOps, place the reviewed chart under the path referenced by `deploy/gitops/helmrelease.yaml`, connect an actual `GitRepository`, and publish the generated effective values as the `values.yaml` key of `sovite-effective-values`. Reconcile the generated public prerequisites and separately managed runtime Secret before the Helm release. Do not apply the full review YAML alongside Helm, since it also includes Helm-owned resources. Re-run binding and target API checks whenever site values or the chart change. Deliver runtime secrets with the site's existing secret management or encrypted Git workflow. The release example contains no live repository identity, credentials or assumption that Flux already exists.

## Qualification and current authority

Use the [declarative lifecycle review](DECLARATIVE-LIFECYCLE.md) before changing an installed generation. The offline plan is not a substitute for infrastructure review or live qualification.

The signing input contains the current generation, selected profile, evidence scope and named checks with `passed`, `failed` or `not_run` status. A signature over incomplete or failed evidence does not enable a grant. Enforced bundles additionally require deployment evidence covering runtime identity, network isolation, receipt boundaries, recovery and task competence. Signing is a privileged operating action; the runtime verifies trusted public keys and the current binding.

`sovite runtime-binding` reports the nonsecret runtime settings fingerprint used for signing. Run signing commands with the same database, artifact endpoint, origin, security settings and `SOVITE_DEPLOYMENT_BINDING` as the installation. The Helm review records the latter value. Configuration changes invalidate old evidence rather than inheriting a green status.

Operators can inhibit a grant immediately from the console. This blocks dispatch and content release and requests cancellation of active work. Resume clears the runtime inhibit only when the current desired grant and qualification still authorize it. A blocked or cancelled task can retain an artifact for operator investigation. Reference contracts expose only fixed receipt/status projections; class-aware contracts and exact `result_readers` permit content only while the output class and current producing-job authority allow it. MCP never returns an artifact-store URL or provider task ID as a read credential.

Choose job and workflow input classes deliberately: omission selects the highest installed class, so lower-class public model routes require an explicit compatible input. Restricted inference remains private even if a cloud destination advertises a high clearance. Install public subscription/Go routes only with exact provider identities, credential references and qualified egress; see [native provider configuration](API_CONTRACT.md#native-authentication-and-provider-selection). A fixed native service must load the same bundle and, when used, the same `SOVITE_HOSTING_ENVELOPE` as the platform so both bind the identical configuration revision. The service-only hosted profile continues to permit internal model-gateway connections only.

For a class reduction or private-to-public workflow transfer, an authorized approver must first perform the installed output contract's procedure and record approval of the exact source digest and output bytes with pinned evidence references. Transfer requests name that durable release and the bound transfer; they cannot append new task text. Current source authority, output contract, receiving role and destination are rechecked at use. An output class label or a completed model call does not constitute declassification approval.

## Backup, restore and export

For the Compose installation:

```bash
python3 scripts/installation.py backup backups/sovite-2026-10-19.tar.gz
python3 scripts/installation.py export backups/operator-inventory.json
python3 scripts/installation.py restore backups/sovite-2026-10-19.tar.gz --accept-replace
```

Backup stops all configured writers, including the native service, before taking a PostgreSQL custom-format dump and logical S3 artifact export. It captures the desired bundle, public trust and native service cache if provisioned, computes checksums, creates a mode-0600 archive and restarts only services that were running before the backup. Symbolic links in copied state are rejected. A consistent backup has an availability cost while writers are stopped.

Restore verifies archive paths and checksums before replacing the database and restoring objects. It preserves current desired configuration and trusted public keys, applies a recovery inhibit to every grant, and verifies the audit chain before restarting prior writers. Failed restoration leaves writers stopped. Review the current generation, qualification and outstanding actions before resuming grants; an old database must not silently revive older authority.

Backups contain private data and belong in approved encrypted backup storage. They exclude runtime credentials, the signing private key, model weights, separately staged native input snapshots and independently managed tool data. Preserve approved source snapshots in their source repository or the site's input storage recovery system. Back up the signing key separately through the site's key custody process. The operator export is a bounded API inventory, not a replacement for backup; it omits private result bodies and may be limited by API pagination.

For Kubernetes, use the database/object-store recovery systems and CSI snapshots selected by the site. Quiesce the control/worker/native deployments for a coordinated snapshot, include native state and configuration revisions, and run `sovite recovery-lock --reason ...` before allowing a restored installation to dispatch. The Compose archive script is not represented as a general cross-provider Kubernetes backup controller.

Database schema versions move forward through ordered migrations. Schema version 2 adds `binding_runtime_state` for model-binding inhibits; 0.1.9 and earlier ignore that table, so rolling an upgraded database back to 0.1.9 is safe. A release refuses to start on a schema version it does not know. A backup restored into an older release must not be newer than that release's schema.

## Database migrations and hosted startup

Stage the database explicitly before starting a hosted instance. Set `SOVITE_DATABASE_URL` to the migration role's connection URL and, for PostgreSQL isolation, set `SOVITE_DATABASE_SCHEMA` to its pre-provisioned schema. Run:

```sh
sovite db migrate
sovite db check
```

These commands use only database settings; they need no operator token, bundle, artifact credentials or signing keys and do not activate a generation. `migrate` creates the version 1 tables and applies the ordered binding-state (2), execution-authority/helper enrollment (3), setup-identity/draft (4), worker execution lease/operation journal (5), and resource gateway owner state (6) steps, recording each version in `platform_metadata`. Existing data and audit history survive the upgrade; repeated migration checks compatibility without resetting state. SQLite DDL and version writes share an explicit transaction; PostgreSQL uses transactional DDL. Run one migration process at a time with all control and worker processes stopped, after a verified backup. There is no automatic downgrade.

Switch the runtime URL to the runtime role, keep the same schema, and set `SOVITE_DATABASE_MIGRATE=never`. Run `sovite db check` as that role, then start the API and workers. Startup is check-only for both `startup` and `never`; neither mode executes DDL. Fresh databases and older schemas refuse startup until the explicit offline `sovite db migrate` succeeds. `Platform.initialize()` checks compatibility before bundle activation or work. Existing first-bundle activation and operational DML still occur after a successful check. The separate native harness receives no platform database credentials and owns an independent local SQLite execution ledger; these settings govern the platform database only.

`db check` is read-only and exits 0 with `{"status":"compatible","schema_version":6}` on success. It exits 1 with JSON containing a stable `code` on stderr for compatibility failures. Startup raises the same code before dispatch:

### Upgrade from 0.1.15 / schema 3 to 0.1.21 / schema 5

Schema 5 is not backward-readable by 0.1.15 (schema 3) or 0.1.17 (schema 4).
This is a one-way database upgrade; the source has no downgrade migration. For
the migration window, stop the control API and every local or remote worker,
take and verify a database and artifact backup, then run the candidate 0.1.21
image once with the migration-role `SOVITE_DATABASE_URL` and the existing
`SOVITE_DATABASE_SCHEMA` value:

```sh
sovite db migrate
sovite db check
```

Require the check to report `schema_version: 5`. Then configure the runtime
role, retain the same schema name, set `SOVITE_DATABASE_MIGRATE=never`, and run
`sovite db check` again before starting 0.1.21 control and local worker
processes. Use a separately provisioned execution-token map if remote workers
will be enabled. Do not let an older image start against schema 5; rollback to
0.1.15 or 0.1.17 requires restoring the verified pre-migration database and
matching artifact backup, then starting the corresponding release. The new
worker lease/operation tables are additive, but the old code rejects the newer
schema marker before doing work.

| Code | Meaning |
| --- | --- |
| `database_schema_missing` | No Sovite schema has been migrated, or the configured PostgreSQL namespace is absent. |
| `database_schema_older` | A supported older version needs `db migrate`. |
| `database_schema_newer` | The stored version is newer than this release supports. Use a compatible release. |
| `database_schema_unknown` | The version marker is malformed or unsupported. |
| `database_schema_incomplete` | Required tables, columns, types, nullability, primary/unique keys, indexes or version/audit-head metadata are missing or incompatible. Restore a supported schema and investigate. |

Migration also refuses unknown/newer versions and incomplete existing schemas before issuing DDL. It does not infer a version from partial tables or recreate missing audit metadata. `db check` does not create a missing SQLite database file or change its journal mode. Compatibility checks validate storage structure and required metadata; use `sovite audit verify` separately to verify audit history.

| Setting | Default | Behavior |
| --- | --- | --- |
| `SOVITE_DATABASE_URL` | `sqlite:///.state/control.db` | Migration or runtime connection URL, selected for the command/process. |
| `SOVITE_DATABASE_SCHEMA` | Unset (empty environment value also means unset) | PostgreSQL schema for every Sovite table; unset preserves the connection's existing default schema behavior. SQLite rejects an explicitly configured schema. |
| `SOVITE_DATABASE_MIGRATE` | `startup` | Both `startup` and `never` perform compatibility checking only. Neither runs DDL. Run `sovite db migrate` explicitly before starting a fresh or older schema. Other values are rejected. |

Helm values `database.schema` and `database.migrate` map to the schema/migration settings on control and worker pods. Compose accepts the same environment variables. For hosted operation set `database.schema` and `database.migrate: never`, and deliver only runtime credentials to workloads. Before a Helm release upgrade, stop old control/worker writers and run a one-shot Job using the candidate image and a migration-role Secret; the chart does not create a migration Job:

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: sovite-schema-migrate
  namespace: sovite
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: migrate
          image: registry.example/sovite@sha256:REPLACE_WITH_CANDIDATE_DIGEST
          command: [sovite]
          args: [db, migrate]
          envFrom:
            - secretRef:
                name: sovite-migration-database
          env:
            - name: SOVITE_DATABASE_SCHEMA
              value: workspace_sovite
```

Apply and wait for that Job to complete, inspect its logs, remove it, then upgrade the Helm release. The referenced Secret supplies the migration-role `SOVITE_DATABASE_URL`; runtime pods retain only runtime credentials. For manual Compose operation, use this order while control, worker and native writer services are stopped:

```sh
docker compose up -d --wait postgres garage
docker compose run --rm --no-deps control db migrate
docker compose up -d --wait
```

The `scripts/installation.py up` command performs the same Compose sequence and refuses to migrate while writers are running. Neither workflow stops or upgrades existing writers automatically. This lifecycle does not provision PostgreSQL roles.

Configured schema names must match `[a-z][a-z0-9_]{0,62}`; `public`, `information_schema` and `pg_*` names are refused. Provision the schema before migration. SQLAlchemy's `schema_translate_map` qualifies every ORM and migration table reference with that schema, and inspection specifies it explicitly. This avoids `search_path` fallback to `public` or another schema when the configured namespace/table is absent. Database grants enforce access boundaries independently; schema qualification alone cannot constrain a role with broad grants. The explicit schema also participates in the runtime qualification fingerprint; changing it invalidates existing evidence. Unset schemas retain the existing fingerprint.

Provision dedicated roles inside the workspace database. The migration role owns only the Sovite schema and tables; the runtime role has `CONNECT`, schema `USAGE`, and table `SELECT`, `INSERT`, `UPDATE`, `DELETE`, with no ownership, schema `CREATE`, database `CREATE`, role inheritance or membership in the migration role. Neither role may access work/audit schemas. For example, as the database administrator (substitute database/schema/role names):

```sql
CREATE ROLE sovite_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
CREATE ROLE sovite_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT CONNECT ON DATABASE workspace_database TO sovite_migration, sovite_runtime;
CREATE SCHEMA workspace_sovite AUTHORIZATION sovite_migration;
REVOKE ALL ON SCHEMA workspace_sovite FROM PUBLIC;
GRANT USAGE ON SCHEMA workspace_sovite TO sovite_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE sovite_migration IN SCHEMA workspace_sovite
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sovite_runtime;
```

After migration, apply the equivalent grant to any previously created tables:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA workspace_sovite TO sovite_runtime;
```

No sequence grants are currently needed: Sovite assigns audit sequence numbers itself. Remove inherited `PUBLIC` access to other workspace schemas and any `PUBLIC` schema/database `CREATE` grants through the workspace database's provisioning policy. A direct role revoke cannot cancel a grant inherited from `PUBLIC` or another role. Verify effective privileges, denied table creation and denied reads of other schemas before enabling dispatch. Supply authentication through the deployment's secret system; do not reuse an owner/superuser URL at runtime.

PostgreSQL migration/isolation tests use `SOVITE_TEST_POSTGRES_URL` pointing to a disposable superuser-accessible database. They create uniquely named schemas and non-login migration/runtime roles, use `SET ROLE` for each role's connections, and drop the fixtures afterward. SQLite tests run without that variable; PostgreSQL tests skip explicitly when it is unset.

## Failure handling and removal

Model outages leave authorized jobs queued or retrying according to their grant. They do not invoke an undeclared cloud fallback. Durable leases let a worker recover abandoned work; non-idempotent or uncertain execution requires intervention instead of blindly repeating an action. A worker that is stopped mid-task (rollout, node drain, eviction) hands the task back at once instead of leaving its lease to expire: a replay-safe task returns to the queue as `worker_shutdown` without being charged the interrupted attempt, and a task that is not replay-safe, such as native Codex, is blocked as `execution_uncertain`. Before 0.1.7 a stopped worker recorded its running task as cancelled. A harness or model that disconnects mid-response, for example because its pod was killed, is treated as an outage: a bounded model call retries, and a non-idempotent harness call such as native Codex is blocked as `execution_uncertain`. Before 0.1.8 that disconnect surfaced as `failed`/`internal_execution_error`, and in 0.1.8 as `failed`/`external_execution_uncertain`; from 0.1.9 every route to an unknown external effect ends `blocked`/`execution_uncertain`. The native service stores request identity separately from the worker queue and returns a cached completed result for a repeat of the same request.

`health/live` checks the API process; `health/ready` checks database and artifact access. Neither endpoint certifies model quality, GPU placement or information-flow policy. `/metrics` is unauthenticated Prometheus text for in-cluster scraping. It reports numbers only: whether qualification is required, whether the active generation is qualified, the effective evidence/record/issuer deadline (`sovite_qualification_expiry_timestamp_seconds`, 0 when none or no absolute deadline), and whether that current record has an absolute deadline (`sovite_qualification_time_bounded`) and the healthy worker count. Alert on `sovite_qualified == 0` whenever qualification is required. Alert before expiry only when `sovite_qualification_time_bounded == 1`: expired evidence, records or issuer keys refuse new work and block queued tasks at dispatch. Allow scrapers with `networkPolicy.metricsScrapers` and keep `/metrics` off public routes. Use the console's worker, queue, inhibit, qualification and audit views to distinguish readiness from authorization.

`installation.py down` removes Compose services and networks while keeping named volumes. Do not use volume deletion as routine shutdown. Helm-managed stateful claims and the explicitly retained model/native claims require an intentional retention decision when uninstalling. To remove an unneeded component later, update its package bindings and grants, drain/inhibit its jobs, export retained state and then remove its deployment. The platform contracts and private artifacts remain inspectable outside the UI.

## Inference caller attribution and prefix observations

The model-facing transports emit stable diagnostic `User-Agent` labels. Use
these labels to aggregate requests at the serving boundary without retaining
prompt, tool or response bodies.

| Transport | User-Agent |
| --- | --- |
| Bounded tool agent, including operator-peer catalog and chat requests | `sovite-platform/tool-agent` |
| Direct native Responses request | `sovite-platform/native-responses` |
| Model connector helper to the installed engine | `sovite-platform/model-connector` |
| OpenCode Go provider paths | `sovite-platform/opencode-go` |

The emitting transport supplies its declared label. A separately managed relay
may supply its own boundary label. Preserve unknown caller counts when logs
cannot identify the original transport. Labels are self-declared telemetry.
Admission continues to require the installed model destination, identity and
current authority checks. Measure a bounded interval of normal
workload traffic and keep commissioning, synthetic exercises and scheduled
qualification traffic distinct from it. Record the observed deployed image and
source revision alongside coverage. A successful synthetic request cannot
establish deployed application coverage.

The bounded tool-agent continuation appends assistant/tool messages to the
existing conversation and reuses the tool declarations. Direct native
Responses preserves the initial input prefix, instructions and tools supplied
by its caller. These wire properties support prefix-cache reuse. Actual cache
reuse and token accounting depend on the qualified serving arrangement and
must be observed separately from transport acceptance.

The following synthetic wire checks cover the transport labels, continuation
prefix and connector forwarding boundaries. They use local fixtures and
synthetic credentials.

```sh
python -m pytest -q \
  tests/test_operator_peer_identity.py::test_tool_turn_keeps_stable_prefix_and_caller_label \
  tests/test_native_responses.py::test_direct_responses_preserves_input_prefix_and_caller_label \
  tests/test_connector_helper.py::test_helper_tls_mtls_EXACT_BINDING_stream_boundaries_and_no_payload_logging \
  tests/test_opencode_go_responses.py::test_go_direct_transport_uses_only_fixed_service_and_stable_actual_job_header
```

A release containing the change must pass the canonical main push CI defined in
`.github/workflows/ci.yaml`. The immutable version-tag publication workflow
independently checks the exact main commit, all six CI jobs, reproducible source
and wheel builds, locked installation and artifact integrity before attesting
and publishing. A local fixture pass is development evidence. Use the reviewed
release's immutable image/package identity and fresh owner runtime qualification
when changing an installed deployment. Keep native supervisor and model-peer
qualification in force.

## Observed distribution validation

`DEPLOYMENT-VALIDATION.json` records the checks actually performed for this delivery. The local installation was bootstrapped, assessed, qualified and exercised through its real API and independent worker, including an MCP request, idempotency, private artifact access, a complete stop/restart, persistence, audit verification and clean shutdown. Helm was used to render and bind the complete reference release and reject invalid configurations. The official Compose CLI parsed and merged the synthetic, native and GPU profiles. Container builds, Docker networking, Helm reconciliation and live Kubernetes network isolation are distinct checks; the report does not claim those took place.

## Site integration and operator-held signing

The chart supports `ollama.runtimeClassName` for an installed GPU runtime and
`ollama.gpuOverheadBytes` to reserve VRAM on shared devices. Resource requests
still determine scheduling; a time-sliced GPU allocation does not promise
exclusive memory or throughput. Measure the loaded model's actual CPU/GPU split.

For Cilium Gateway API, `networkPolicy.controlIngress.ciliumGateway: true`
permits the `ingress` identity to reach only the control service on TCP 8080.
`networkPolicy.ciliumAPIServer: true` permits only the worker to reach the
`kube-apiserver` identity on the configured API port. Keep explicit API addresses
and run the installer's live endpoint validation. Kubernetes RBAC independently
restricts the namespace and resource verbs. Test both allowed and denied paths.

`nativeHarness.workspace.configMap` can provide a small approved read-only
fixture instead of a PVC. The chart rejects simultaneous ConfigMap/PVC sources.
`persistenceLabels` on `postgres`, `garage`, `nativeHarness` and `ollama` lets a
site enroll volumes in its existing backup system. Verify the resulting live
volume membership; cache files and durable execution ledgers have different
recovery requirements.

`scripts/qualify_kubernetes.py` signs from the operator workstation without
copying a private key into a workload. Open a loopback PostgreSQL port-forward,
then supply the explicit context, namespace, bundle, rendered effective values,
private runtime JSON, signing/public key paths, evidence, and local database
port. It verifies the live runtime fingerprint and active generation before
signing. The database connection uses the local tunnel while the signature binds
the installation's original database address. A qualification's scope must state
what was actually observed; commissioning evidence is not production evidence.

## Isolated model gateway (PR 3)

Status: **an opt-in P08 remote-worker candidate routes tool-agent Chat requests
through the inference listener; default and native workers remain unrouted**.
Do not enable it as an enforced route. The local candidate has no chart or
worker egress policy, and does not qualify retry accounting, enrollment
issuance or demand cutover.

Run `sovite db migrate` with the migration role before upgrading runtime processes.
Schema version 3 adds `execution_authority`, `helper_enrollments`, `helper_sessions`
and `inference_requests`; versions 1 and 2 upgrade without altering job snapshots,
qualification, inhibits or the audit chain. Schema version 3 is not readable by
releases before this one; rollback requires a database restore from before the upgrade.
Runtime
startup can use `SOVITE_DATABASE_MIGRATE=never` and `sovite db check` as before.

The control service needs `SOVITE_AUTHORITY_TOKEN`, a dedicated random credential
of at least 24 characters, and `SOVITE_EXECUTION_WORKLOAD_IDENTITY` (initially
`worker`). It accepts only that gateway credential on `/internal/authority/*`.
Keep those routes private and serve control through authenticated HTTPS trust.
Operator/caller tokens and helper certificates cannot call them.

Start the separate process with `sovite gateway`. It reads only the JSON file
named by `SOVITE_GATEWAY_SETTINGS`. Its allowed fields are:

| Field | Purpose |
|---|---|
| `authority_url`, `authority_ca_file` | Fixed HTTPS control origin and explicit workload trust bundle |
| `authority_token` | Gateway's dedicated authority credential |
| `workload_tokens` | Map of execution workload IDs to distinct inference bearer credentials |
| `cert_file`, `key_file`, `helper_ca_file` | Gateway server certificate/key and separate helper client trust |
| `connector_host`, `connector_port` | mTLS WebSocket listener, defaults `0.0.0.0:8443` |
| `inference_host`, `inference_port` | Workload HTTPS listener, defaults `127.0.0.1:8444` |

Mount a reduced environment and only those secrets. **Never mount the shared
runtime environment**, database, S3, operator credentials or CA signing keys in
this process. Helper trust must use a separate CA/intermediate from workload
trust. Both gateway listeners require TLS 1.3; the connector requires a client
certificate and the `sovite-inference.v1` subprotocol. Compression, ambient proxy
use, payload access logging and redirects are disabled.

Preprovision approved helper certificates out of band, then register their public
certificate with `sovite.authority.provision_enrollment()` against the active
binding, installation, enrollment ID and connector role. This administrative
in-process registry writes public trust only; certificate issuance, renewal and
rotation automation arrive in PR 6. Do not reuse a helper key as workload identity.

`Gateway.infer()` is the internal async entrypoint. The HTTPS equivalent is
`POST /inference/{binding_id}/{operation}` with the exact inference body and:

- `Authorization: Bearer <execution workload credential>`
- `X-Sovite-Capability`, `X-Sovite-Job`, `X-Sovite-Fence`
- `X-Sovite-Deadline` (absolute whole Unix seconds)

Successful streaming preserves the original chunks/SSE bytes. A terminal gateway
failure after response headers is an SSE `sovite_error` event containing only a
bounded `code`; it must be treated as failure. Pre-stream denials return JSON.
These staging interfaces do not configure native provider clients (PR 4).

Operator-only `POST /api/bindings/{id}/inhibit` and `/resume` accept the same
`{"reason":"..."}` body as grant controls. Inhibit fences helper sessions. Resume
requires an enabled binding and current qualification. After
`model_cancel_unconfirmed`, independently establish that old generation has
stopped before explicitly clearing the inhibit and reconnecting a helper.
A gateway restart produces visible interruption, never recovery by replay.

Worker lease renewal refreshes the current execution capability to at most 60
seconds from renewal, capped by the execution deadline, in the same locked
transaction. Revoked capabilities and replaced fences are never revived. Permits expire
within three seconds, control calls within one second, and cancellation waits at
most the binding's qualified bound capped at six seconds. A failed control call
never extends a permit. The development pilot proves local HTTP operation stop
against a cooperative test engine; it does not prove real provider stop bounds.
Qualification must account for permit expiry, engine abort latency and transport
latency together. Public test evidence contains no installation addresses or data.

Terminal inference requests and closed helper sessions are retained for
`SOVITE_AUTHORITY_RETENTION_DAYS` (positive integer, default 7). Worker lease
recovery, including idle polling, sweeps at most once per hour across all workers,
deleting at most 500 rows from each table per sweep. Request age is measured from
the terminal update; session age from closure. Active rows and sessions referenced
by retained requests are preserved. This sweep does not delete job or audit history.
Abandoned active requests whose permit plus the binding's cancellation bound has
elapsed become `interrupted` / `model_cancel_unconfirmed` at the next authority
check and visibly inhibit the binding. Reconnect closes stale helper sessions
after six seconds without a control heartbeat, or when they belong to an old
gateway; uncertain requests still require the operator inhibit/resume procedure.

## Hosted mode: policy roles and offline qualification

The hosted policy contract is in [PLATFORM-SPEC](PLATFORM-SPEC.md#hosted-policy-envelope-and-qualification).
This is a service-only policy/qualification foundation, not a hosted Helm profile.
Do not copy the standalone chart's direct `modelPeers`, provider egress or
`modelCredentials` into hosted deployment configuration. Preserve strict default
deny, including DNS policy, and qualify the service-only network explicitly.
Required internal paths include DNS and PostgreSQL, as well as approved control,
gateway and authority services. No public model/provider Internet egress is granted
by an envelope; helpers initiate connections. Actual network rendering and packet
qualification belong to the hosted deployment work.

Supply a host-controlled `SOVITE_HOSTING_ENVELOPE` JSON file and separate tokens
of at least 24 characters in `SOVITE_AUTHOR_TOKEN`, `SOVITE_ACTIVATOR_TOKEN` and
`SOVITE_OPERATOR_TOKEN`. All role and caller tokens must differ. Keep
`SOVITE_REQUIRE_QUALIFICATION=true`. The envelope selects the workspace,
installation, revision, namespace, total resource ceilings, classes, exact service
destinations (including complete retention declarations) and approved packages; its schema and bounds are public owner
contracts. A minimal placement policy is:

```json
{"namespace":"workspace","resources":{"max_replicas":1,"max_cpu_millis":1000,"max_memory_bytes":536870912}}
```

This is the `placement` field, not a complete envelope. Fill every required field
from `config/hosting.schema.json`; do not accept tenant-provided envelope files.
Bundle namespaces must equal the host selection; approved hosts use
`service.namespace.svc` or `service.namespace.svc.cluster.local`. C1 must be
explicitly present in `allowed_data_classes`. Canonical C2/C3 vocabulary can remain
in the bundle, but grants, destinations and hosted content cannot use those classes.

After explicit database migration, `sovite init` leaves a new hosted installation
awaiting activation. Authors submit `{"bundle": ...}` to `POST /api/bundles` or
run `sovite compile path/to/bundle.yaml` with `SOVITE_AUTHOR_TOKEN`. An activator
calls `POST /api/bundles/{generation}/activate` or runs
`sovite activate GENERATION` with `SOVITE_ACTIVATOR_TOKEN` for the first
activation. Every later change must name the generation it replaces, with
`--expected-current` or the `activate-if-current` route; see
[activation guards](DECLARATIVE-LIFECYCLE.md#activation-guards). Both hosted CLI
commands are authenticated clients of the running control service: they send one
bounded HTTPS request, need no database credential, and never read
`SOVITE_HOSTING_ENVELOPE`, whose authority stays with the serving process.

Point them at the service explicitly with `SOVITE_CONTROL_URL`: a fixed HTTPS
origin with an optional port and no credentials, path, query or fragment. Set
`SOVITE_CONTROL_CA_FILE` only to add a private CA; ordinary certificate and
hostname validation stays enabled and system trust is used otherwise. The bundle
path is the positional argument, else `SOVITE_BUNDLE_PATH`, else
`config/platform.local.yaml`. Compilation requires an HTTP 201 response and
activation 200. Other statuses, redirects, malformed, encoded or oversized
responses, TLS/transport failures and missing configuration exit 1 with bounded
diagnostics that never include the selected token or response text. There are no
automatic retries. If an activation request loses transport, the outcome is
unknown: inspect the current server state before retrying, because the server may
already have activated that generation. Do not assume rollback. A server denial
remains a denial.

Hosted mode refuses `reload` before any runtime or database work; compilation and
activation must be separate steps. The API server requires all role tokens. A
hosted CLI command loads only its role's configured token, so neither command
needs the other role's token or the operator token. Other online administrative
CLI commands use `SOVITE_OPERATOR_TOKEN`. An author has no activation or
operational artifact access. The operator can inhibit/cancel and inspect private
operational state, but its token cannot author or activate hosted policy. Bearer
credentials and cookie sessions follow the existing auth scheme; cookie mutations
require the exact configured Origin. Database owners and direct database access
remain trusted and can rewrite configuration and authority; this client boundary
does not by itself split database roles or isolate those owners. Keep database
credentials on trusted administrative hosts and use the HTTP API for tenant role
enforcement. Standalone configuration changes remain Git/CLI only; bundle
mutation HTTP routes do not exist.

Every destination's `retention` object, including its in-memory cache bounds and
cleanup flags, must exactly match the host-owned envelope, even for unused and
non-inference destinations. Tenants cannot enable logging or persistent context
beyond that declaration.

Provision public trust with `SOVITE_QUALIFICATION_ISSUERS`, a JSON array such as:

```json
[
  {"path":"/trust/platform.pem","role":"platform","not_before":1700000000,"expires_at":1893456000},
  {"path":"/trust/tenant.pem","role":"tenant","workspace":"workspace-a","expires_at":1893456000}
]
```

Times are Unix seconds; choose actual reviewed validity windows. Both current
verification time and the record's signed `created_at` must fall in the issuer's
`not_before <= time < expires_at` interval. Explicit issuers
require `path`, `role`, `expires_at`; `not_before` is optional. Only tenant issuers
carry `workspace`. Each key must have exactly one issuer entry; duplicate key
material, even in different files or roles, is a startup configuration error. `operator` is
supported for standalone trust; the existing `SOVITE_QUALIFICATION_PUBLIC_KEYS`
list remains valid outside hosted mode. Unscoped keys do not count in hosted mode.

Keep the tenant Ed25519 private key on an owner-controlled signing device or
workstation and the separate platform key outside the hosted cluster. Neither
belongs on the helper, worker or API, and neither is a release-promotion key.
Runtime services need public trust and signed records only. Collect deployment
evidence for each role using the exact check names in PLATFORM-SPEC. Record actual
measurements, limitations and current runtime binding; synthetic or not-run
results cannot qualify hosted dispatch.

On the signing workstation, provide the reviewed bundle and envelope and the
installation's **nonsecret** runtime settings (database identity/schema, artifact
placement, origin, secure-cookie/qualification settings and deployment binding).
Database passwords and runtime bearer tokens are unnecessary in hosted offline
signing. `keys`, `runtime-binding` and offline `qualify --output` do not open a
database or construct a runtime. Standalone `keys` and `runtime-binding` retain
their operator-token requirement. Enforced bundles require evidence with the
exact runtime binding for both online and offline qualification.
Select the relevant private key only on that workstation:

```bash
sovite validate path/to/bundle.yaml
sovite runtime-binding
SOVITE_QUALIFICATION_PRIVATE_KEY=/offline/tenant-private.pem sovite qualify --role tenant --evidence evidence/tenant.json --profile hosted --issuer workspace-owner --output tenant.qualification.json
SOVITE_QUALIFICATION_PRIVATE_KEY=/offline/platform-private.pem sovite qualify --role platform --evidence evidence/platform.json --profile hosted --issuer hosting-platform --output platform.qualification.json
```

Set `SOVITE_BUNDLE_PATH` and `SOVITE_HOSTING_ENVELOPE` to the reviewed local files;
`--profile` must match the bundle's effective profile and evidence. The examples
assume a profile named `hosted`. Import on the runtime's administrative host:

```bash
sovite qualification-import tenant.qualification.json
sovite qualification-import platform.qualification.json
sovite qualification-export QUALIFICATION_ID --output archived.qualification.json
```

Import verifies the signature, key id, role, workspace, generation/profile, runtime
binding, envelope revision, validity and required checks before storing. Duplicate
ids, other-workspace records and superseded generations are refused. Export
includes the payload, signature, PEM public key and `public_key_id`, the SHA-256
digest of the raw 32-byte Ed25519 public key. Never include a private key. Retain
these files with the evidence set in the owner's approved storage.

Revoke by adding key ids to `SOVITE_QUALIFICATION_REVOKED_KEYS`, a JSON array of
`sha256:...` values, or remove their issuer entries. Deploy the updated trust
configuration to **every** API and worker process. Environment settings load at
process start: restart/reconcile those processes to apply a changed list. Once
applied, every authorization check refuses the revoked key immediately, including
claim, renewal and release; historical signed records remain stored for audit.
Key expiry applies independently of record expiry. Missing/unreadable trust files
fail closed. For rotation, use distinct keys and entries, obtain both newly valid
role records, and remove/revoke superseded keys deliberately.

Any envelope change, including placement or revision, changes hosted generation
identity and the runtime binding. Recompile, activate and obtain both signatures
against that new binding. Existing inhibits remain; after restore, run the existing
recovery lock and review effects before resuming. A valid signature pair is no
substitute for actual gateway, external-worker, artifact-custody and network
qualification; those integrations are not supplied by this policy change.


### Bounded agent-led setup (opt-in source capability)

Schema version 4 adds `setup_principals` and `setup_drafts`. Use the existing explicit
`db migrate` procedure before starting with `SOVITE_DATABASE_MIGRATE=never`. Older
binaries refuse the newer schema; restore a compatible backup for rollback. Runtime
setup requests perform DML only. Back up both tables together with bundle/audit state.

Enable with `SOVITE_SETUP_API_ENABLED=true` and an explicit, stable
`SOVITE_SETUP_INSTALLATION_ID`. Changing that ID makes previous setup credentials and
drafts unusable. Enablement and the active setup installation ID are included in
the runtime qualification binding; changing them requires fresh qualification.
Defaults leave all setup endpoints absent. This local identity is
not a hosted tenant assertion, workload attestation or general task identity.

1. Operator: `POST /api/setup/principals` with `name`, optional `ttl_seconds` (60–86400),
   and `envelope`: exact new `models` definitions, existing `harnesses`, existing
   `grants`, and `max_steps`. The token appears once in this response; store it on
   the authorized agent side. The database stores only its SHA-256 digest.
2. Setup agent: `GET /api/setup/context`, then `POST /api/setup/drafts` with
   `idempotency_key`, `base_generation`, one exact approved `model`, `agent_id`,
   `agent_name`, `harness`, `instructions`, `max_steps`, and `grant`. New agents have
   no tools. Only the selected existing grant's agent reference changes. No caller,
   clearance, storage, credentials, compute or runtime settings can be edited.
3. Agent: `GET /api/setup/my-drafts/{id}` returns its own draft metadata. Agent
   responses never contain the installation bundle. Operator:
   `GET /api/setup/drafts/{id}` inspects the full validated proposed bundle.
4. Operator: `POST /api/setup/drafts/{id}/activate` with the exact `generation`.
   Expired/revoked author or changed active base refuses activation. An identical
   activation retry succeeds only while that revision is still active and its
   author remains current. Qualification is never minted by setup or activation;
   apply the existing qualification procedure to the exact new generation.
5. Operator: `GET /api/setup/principals` inventories credential IDs without tokens
   or token digests (100 per page; pass `after=next_cursor` for the next page). Use
   this to revoke unused principals after an uncertain mint response; a lost token
   cannot be recovered. Operator: `POST /api/setup/principals/{id}/revoke` immediately prevents further
   proposals and activation of pending drafts. Revocation does not revert an already
   activated configuration; inhibit affected grants using existing operator controls.

Use ordinary task-caller and worker identities for execution. Setup credentials
cannot use operator, task, artifact or qualification surfaces. See
[the implementation plan](AGENTIC-SETUP-PLAN.md) for remaining real-model, Vuoro and
hosted acceptance gates. The setup API is not enabled in hosted deployment packaging.


For a disposable real-inference assessment, run
`python scripts/qualify_agentic_setup.py --help`. The runner requires an explicit
loopback Ollama endpoint and expected digest; it refuses non-C0/non-synthetic inputs,
never downloads a model or substitutes a synthetic adapter, and writes private bytes
only to the explicitly supplied `--private-artifact` path. The summary is bounded
execution evidence; it does not accept Vuoro work or qualify hosted operation.


### Coordinator landing decision of 2027-01-01

The earlier releases below had no merge authority. The operator now assigns
main-branch landing to dispatched coordinators through a separate owner command.
Development mode and an explicit repository grant are required. See the
[grant, recovery procedure and first-use requirements](repository-runtime.md#coordinator-landing).
The repository runtime, workflow handoffs and model sessions retain their
original limits.

### Candidate 0.1.22

The fresh 0.1.22 candidate includes the native-harness startup credential guard
and the qualified repository-session, resource-read and candidate-export source
seams. The previously published 0.1.21 tag and artifacts remain immutable.
This version adds no database migration. Keep the existing explicit migration,
backup and startup compatibility procedures when upgrading an older schema.

Native harness startup refuses inherited control/store settings and execution
tokens before loading configuration or starting the native process. This is
separate from the remaining default worker SQL/S3 boundary, remote-host
commissioning, per-user caller identity and enrollment/lifecycle qualification.
Source packaging or a rendered chart does not establish those live properties.
The repository seams remain subject to their documented source-only admission
and do not enable automatic worker launch, publication or merge.

### Candidate 0.1.23

This candidate includes the remote-worker heartbeat configuration preflight
and the resource-owner gateway source slice. The resource gateway remains
uninstalled source: no live deployment, customer qualification, high
availability, or resource-owner commissioning is claimed. It has no default
policy and its poll/admin processes are not started by the platform.

Execution-owner schema version 6 adds resource-gateway owner state. Upgrading
from schema 5 requires a verified database and artifact backup, stopping the
control API and every local or remote worker, then running `sovite db migrate`
once with the migration-role database URL and existing schema. Require
`sovite db check` to report schema version 6 before starting the candidate with
the runtime role and `SOVITE_DATABASE_MIGRATE=never`. There is no downgrade;
rollback requires restoring the matching pre-upgrade database and artifact
backup before starting a schema-5 release. Runtime startup performs no DDL.

The remote-worker CLI now validates its absolute heartbeat path before opening
or creating the execution journal. This changes neither remote enrollment nor
worker authority. The candidate also preserves the existing hosted migration
procedure; release packaging, source tests, or a rendered chart do not
establish live adoption or qualification.

### Candidate 0.1.24

This source candidate adds the schema-7 resource-owner catalogue/request
migration and repository recovery release API 1.3. Schema 7 preserves existing
resource records and requires an explicit migration; schema-6 runtimes refuse
schema 7, and schema-7 runtimes refuse older schemas. Follow the schema-7
preflight, backup, migration, and rollback boundary in
[the resource-owner v2 contract](contracts/resource-owner-v2.md).

The repository recovery release API records source-backed recovery copies
under the current caller authority. Its source tests do not establish production
deployment, hosted qualification, merge authority, or native execution
qualification. Other bundled inference and native-runtime source does not
qualify Responses C0 or any model/service for production use. Source packaging
and rendered deployment configuration likewise do not establish live adoption.

### Candidate 0.1.25

This candidate adds the operator-only native activation read in repository
repair contract 1.4 and binds native activation to the current owner attempt.
It also adds the default-off repository-only worker mode used by the fixed
native cohost. The owner rechecks the current lease and execution authority
before effects; activation does not extend the original execution deadline.
See [the repository repair contract](contracts/repository-repair-v1.md) for
the exact read and refusal boundaries.

The database remains at schema 7. Source tests and release packaging do not
establish deployment, a separate native VM, model qualification, or production
serving. Existing schema migration and rollback requirements still apply.

### Candidate 0.1.26

This candidate adds durable route preferences and exact structured release
selection, operator recipe validation and idempotent trigger admission, scoped
private review packets, private owner dispatch coordination, and private
interactive session lifecycle intent and projection. An uncomposed authority
refuses new effects or attachment. See the [private owner dispatch design](private-owner-dispatch.md)
and [interactive session verification](../verification/interactive-sessions/README.md).

The database requires explicit schema 10 migration. The
[synthetic schema 6 to 10 restore exercise](qualification/sovite-v6-to-v10-synthetic-fixture.md)
retained prior Jobs, artifact digests and audit history. Before an installed
migration, qualify a coherent backup and restore of that installation's real
state. The older runtime refuses the newer schema; rollback uses its coherent
restored state pair. The [native recipient chart profile](../deploy/helm/sovite/NATIVE_PERMIT.md)
is limited to disposable development C0 qualification until independently
separated command execution and credential boundaries are commissioned. Route
preferences, provider observations and the source release do not activate any
new dispatch authority.

### Repository execution host composition

The optional [installed repository runtime](repository-runtime.md) connects a
protected resolver, owner, worker and retained-candidate transport. This source
does not yet ship the fixed native VM driver or a qualified native model
bridge; configuring the runtime currently keeps repository launch unavailable.
Commission and qualify those actual boundaries before advertising execution.


## Adopting change-bound commissioning

The [security contract](SECURITY.md#change-bound-commissioning-opt-in) defines
which evidence can use `--until-change`. This removes repeated signatures over
unchanged commissioning evidence. It does not run checks, convert existing
records, clear recovery inhibits, or qualify an unobserved installation.

1. Release and install the reviewed Sovite source on **every** control API,
   worker and offline signing/import client. V3 uses the existing numeric expiry
   column; no database migration is needed. Older verifiers fail closed on V3.
   Keep the installation held or retain suitable unexpired legacy evidence
   during a mixed-version rollout. Source tests establish neither image
   publication nor deployment.
2. Update deadline alerts before adoption: combine an approaching
   `sovite_qualification_expiry_timestamp_seconds` with
   `sovite_qualification_time_bounded == 1`. Continue monitoring
   `sovite_qualified == 0` and actual service/network/recovery health.
3. Re-evaluate retained deployment evidence under the current generation and
   runtime binding. Collect missing observations. For every required check,
   preserve its actual observation time and reference/hash, and explicitly set
   `valid_until` to its real absolute deadline or `null` for a change-bound
   commissioning fact. A scope must say what was tested and what remains
   unqualified. Review time-sensitive network/provider/recovery/model claims;
   do not remove their real deadlines or relabel synthetic tests as deployment
   evidence. No automatic conversion or periodic signer is provided.
4. Under the installation's existing operational authority, sign/import once:

   ```sh
   sovite qualify --evidence commissioning.json --profile PROFILE --until-change --output commissioning.qualification.json
   sovite qualification-import commissioning.qualification.json
   ```

   The Kubernetes operator helper also accepts `--until-change`, mutually
   exclusive with `--valid-days`, and retains its live generation/runtime
   cross-checks. Hosted installations must still issue and import independent
   `--role platform` and `--role tenant` records using their separate issuers;
   the generic example above is for a standalone operator.
5. Observe qualified status, the current binding, both hosted roles where
   applicable, effective evidence/issuer deadline, worker behavior and all
   inhibits before retiring calendar renewal. The API exposes
   `effective_expires_at`; the console labels an unbounded current V3 record
   "Until configuration or runtime change". Zero expiry alone proves nothing.
   An expired observation requires a new observation. A changed configuration,
   runtime placement or hosting envelope requires applicable new qualification;
   loss/revocation/expiry of issuer trust blocks the existing signature.

Rollback to a pre-V3 runtime rejects change-bound records. Restore valid legacy
evidence for that exact binding or keep admission held. Signing/importing
records never clears recovery inhibits or resolves uncertain worker effects.
Application rollout, issuer/key management and any real signing remain
separately authorized operational work.


### Candidate 0.1.27

The integrated candidate includes timed route cohorts, signed scoped provider
observations, the opt-in Vuoro budget transport, standalone independent model
witness launchers and the bounded private Castle recipient protocol. Each
external authority must be explicitly installed and independently qualified.
The ordinary private control and worker startup remains independent of these
optional authority components. Release archives carry source and chart version
0.1.27; site commissioning requires immutable image pins and the reviewed
installation-specific configuration.

### Candidate 0.1.28

The optional Keep owner supports durable material receipts and the separately
enrolled Garage S3 backend with immutable, serialized owner write intents.
The standalone route evidence attestor verifies separately signed qualification,
entitlement and pricing facts before issuing complete scoped snapshots. The
optional budget-dispatch transport binds each request to the exact independently
enrolled scope and authenticates the dedicated Cloud adjunct. See
`docs/operations/keep-owner.md` and `docs/private-owner-dispatch.md` for the
configuration and operational qualification requirements.

### Candidate 0.1.29

The standalone OpenCode catalog collector can combine an actual bounded
credential-free inventory or separately signed reviewed catalog evidence
with an independent positive account entitlement assertion. It supplies
signed route attestor facts for an explicit enrollment and expiry. See
`docs/private-owner-dispatch.md` for the operational qualification.

### Attested source releases

Future version tags use the repository's `publish-release.yaml` workflow.
The workflow requires the exact tagged commit on canonical main and all six
CI jobs to pass. Two independent tracked-source builds must produce the same
source archive and wheel, and an isolated locked installation must pass.
The source manifest and wheel RECORD are independently verified, and the
workflow attests the four release assets before publication. A retry of an
incomplete draft verifies every existing asset and uploads only missing
assets. A published release or mismatched draft requires operator review.

Before creating a new version tag, the repository owner enables GitHub's
immutable releases setting and confirms its status with an administrator
credential. The settings endpoint requires Administration read access. The
publication workflow retains its existing scoped token permissions.

```sh
gh api repos/bayleafwalker/sovite/immutable-releases --jq .enabled
```

Require `true` before tagging. The publisher checks the public remote tag
against the release commit before publication. After publication it requires
GitHub's `isImmutable` field to be true and checks the published tag, marker,
exact asset inventory and remote tag commit again. A failed post-publication
verification requires owner investigation. Preserve the existing release and
tag. Use a new version for a corrected release. See the [GitHub immutable
release documentation](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases).

### Candidate 0.1.30

The optional private [direct C0 session owner](operations/direct-c0.md) supports
fixed synthetic session admission, scoped leases and restart-safe occurrence
replay, with protected input receipt issuance and an independently checked close.
Use the enrolled installation profile and a separate protected owner store.
Optional native Claude and OpenCode build targets consume the reviewed
digest-pinned Nix tool supplies. Tool supply checks establish executable
identity and readiness; provider access and separate guest credentials require
site qualification.

### Candidate 0.1.31

Use the [remote operations console CLI](operations/remote-console.md) with
the same private HTTPS owner and exact revision-bound requests as the browser.
The optional separate-container native recipient profile holds the TLS key
and check-only owner permit token outside the recipient container. The
[guest boundary design](native-recipient-guest-boundary.md) identifies the
remaining separate guest, ledger and provider-account isolation qualification.

### Candidate 0.1.32

The optional fixed C0 Castle SIG guest route uses the reviewed Sandbox
controller and exact template, pool, claim, runtime and Pod identity. See
[Castle recipient operations](operations/castle-recipient.md) for qualification
and the independent absence and expiry boundaries. The Routes editor now
supports a provider preference with stable harness kinds and model destination
boundary plus latest-qualified family/class selection. Typed review packet
admission can compose a dedicated [private owner dispatcher](private-owner-dispatch.md)
with exact independently enrolled Work proof, budget and route evidence. The
new proof client is source-compatible with the separately qualified scoped
owner endpoint; installed owner enrollment and actual worker/provider
qualification determine live availability.

### Candidate 0.1.33: scheduled private review owner runtime

A private installation can explicitly set `SOVITE_REVIEW_DISPATCH_RUNTIME_CONFIG` for `sovite serve` and a dedicated `sovite worker`. The control process admits the typed review packet and returns the ordinary immutable recipe receipt. The trusted owner-side worker polls only exact enrolled occurrences, claims the occurrence-specific lease, durably marks the original budget reservation, and checks current Work, route and local lease authority before provider boundaries and result release. An uncertain started attempt is held for reconciliation; neither the ordinary worker nor a restarted scoped worker may replay it. Expired routed leases retire through the dedicated recovery scope, including a removed enrollment's historical Job.

The owner file must be a regular, owner-readable-only file with an absolute path, and must be replaced atomically by the trusted owner when adding or withdrawing enrollments. On each proof and resource credential read the runtime revalidates the exact current entry. The control process and worker reload added entries without restarting. The existing active generation, recipe identity, Work receipt, budget scope and route evidence remain independently authoritative. This file must be materialized as an owner-owned file (for example by the private site's credential staging procedure); directly mounted symlinks are refused.

A static private runtime with an empty occurrence array can capture validated
enrollment intents before the independent issuer publishes actual Work proof.
The local owner observation command `sovite review-enrollment-intents` provides
a bounded digest-only handoff. See [durable enrollment intent](private-owner-dispatch.md#durable-enrollment-intent)
for the exact observation schema and issuer lifecycle.

The closed `sovite.private-review-runtime/v1` document contains `schema`, `policy_id`, `enrollment`, `route_evidence` and `occurrences` (0–256, with a 512 KiB file bound). The enrollment contains exactly `recipe_id`, `caller`, `workspace_id`, `repository_id`. The route evidence enrollment contains `issuer_id`, `public_key_pem`, `grant_ids`, `max_ttl_seconds`. Every occurrence has the following members.

- `occurrence`: the authenticated `OwnerOccurrenceProof` fields for the exact canonical recipe packet/task. It includes the owner-issued `budget_dispatch_scope_digest`.
- `work`: the remote principal, OAuth client and grant, principal epoch, lease generation and exact run invocation receipt digest (`remote_principal_id`, `remote_client_id`, `remote_grant_id`, `principal_epoch`, `lease_generation`, `run_receipt_digest`).
- `budget_scope`: the independently enrolled `BudgetDispatchScope` document, including the exact Work principal, lease, invocation and budget identity.
- `budget`: exact installed `grant_id`, billing `provider` and `route`, HTTPS resource, environment and OAuth issuer, access-token verification key (`access_token_key_pem`, `access_token_key_id`), absolute `access_token_path`, `ca_pem`, and `catalog_revision`. The access token is read from the separate owner file only after checking current enrollment and its signed JWT claims.
- `record_key`: the exact `dispatch_occ_` key derived by the typed occurrence admission contract, and `policy_route_id` for the reviewed candidate. The context resolver confirms the persisted lineage, selected candidate and original reserve/mark operation key before sending any effect request.
- `evidence_path`: absolute owner-only path to the independently signed complete route evidence envelope (`sovite.owner-route-evidence/v1`). Revocation or replacement is verified by the existing monotonic evidence store before claim and before each live provider boundary.

The trusted owner-side process has owner-database and scoped resource access. Its reviewed production execution profile permits only a single no-tools enforced operator-peer call into the separately isolated private inference service. Development demo fixtures are synthetic. Broader native or tool execution requires its own Castle recipient boundary.

The runtime requires the independently deployed scoped Work proof endpoint and actual owner enrollment, a current matching signed attestor snapshot, and current budget owner resource token. The C3 operator-peer model additionally requires the separately enrolled host-root witness before inference. Ordinary, collector and preview credentials cannot mint these owner facts. The coordinator's route preference rules remain the adjustable operator controls. Automatic creation of fresh correlated Work enrollments from new event/daily packets is a separate owner integration; this runtime consumes already reviewed, current enrollments and their independently issued resource credentials.

### Candidate 0.1.34: independent Work issuer

The optional independent review Work issuer consumes an exact pending
occurrence intent plus an owner-reviewed, time-bounded call approval. It
journals each narrowly scoped task creation, run registration and Work lease
claim before the owner call, verifies the exact item revision and release
basis, and reconciles uncertain responses through the same operation key.
Heartbeats retain the original lease identity. See
[private owner dispatch](private-owner-dispatch.md) for the separate issuer
configuration and enrollment requirements. Provider and model authority remains
with the qualified dispatcher and budget owner. The program census implementation
is available for offline reconciliation fixtures; the production gate remains
disabled until the real custody and reconciliation prerequisites pass.

### Upgrading a native Codex harness from 0.1.25 or earlier

The harness refuses a model without `native_codex_catalog` and reports
`native_runtime_unavailable`. Add it to each Responses model that a native Codex
agent uses, as in `config/platform.kubernetes.yaml`, then activate the new bundle.
See [native event receipts](native-event-receipt.md). Run one real job on the
native grant after the upgrade; health checks do not cover this.

## Audit checks at production scale

Run the usual offline `sovite db migrate` as the owner, even on schema 10.
The transaction builds the optional (action, target, sequence) lookup index
for landing and census if absent. Budget space and time for an index build.
There is no full hash check during migration, startup or readiness. The first
check starts at the current head. Runtime needs only its existing DML grants.

| Path | What it checks |
| --- | --- |
| Owner transactions, including recovery | Under the audit-head lock, compare the actual newest row to metadata, rehash the last 32 rows and check one backward page of up to 256. Failure prevents the action. Commit the cursor with the action. |
| Ordinary append, including remote pulls | Serialize on the same head and hash the new event. As before, appending alone does not validate earlier history. Operation replay and lookup use all three primary key columns. |
| Control process | Roughly one second after startup and one second after each check finishes, run the owner check in a thread even when idle. Each replica contributes progress. Monitor logs for `Audit patrol failed`. |
| Overview and audit listing | Use one read snapshot per audit check. Check the same page and at least the tail, including all listed rows (up to 1,000). No cursor movement. `valid` covers this window only. `events` is the claimed head sequence. |
| Explicit `sovite audit verify`, assessment and coordinator landing CLI | Rehash every event from genesis against one snapshot and compare the head, independently of the cursor. The full check streams 32 rows per batch without the authority lock. Landing also replays its complete journal outside the lock and rechecks the head before recording a new intent. |

A changed head, deleted tail with unchanged head, bad recent hash or broken
link inside the tail fails on the next check while visible. Every page starts
with an expected hash and sequence. Its last previous hash anchors the next
page. At genesis the check requires sequence one, the zero predecessor and
no earlier rows. New writes cannot extend a pass in progress. At 6.5 million
rows one pass takes 25,391 successful steps, about seven hours at one per
second before check time and contention. A persistent edit ahead of the walk
fails when reached. An edit behind it, including a bad append that has aged
out of the tail, fails by the next pass through that row. A failed page
does not advance. Owner rollback also rolls back progress. An offline control
process makes no background progress. Run the full command for an immediate
decision about older data.

The `platform_metadata.audit_reverse_cursor` record contains the next sequence
and hash with an unkeyed checksum. Malformed records, checksum errors, points
outside the chain and disagreement with either adjacent link fail closed.
Deletion restarts from the head. Restoring a valid old cursor or fabricating
a consistent point can delay a check until the next pass. It never certifies
a prefix. After a failure preserve evidence and run the full command. If only
the cursor is damaged, stop writers, verify the full chain and remove just
that metadata key before restarting.

These are local consistency checks. A coordinated rollback of head and events
to a consistent prefix, a coherently rehashed replacement, repeated interference
with scan progress or transient edits between checks require independent
monitoring and trusted external checkpoints. Preserve those outside this database.
