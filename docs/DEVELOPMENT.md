# Development environment

Run from the root of any checkout or worktree. Every command except `help` first
makes sure this tree's own `.venv` is current, so a fresh worktree needs no
separate step. Nothing is installed system-wide (uv keeps its Python builds and
package cache in your home directory).

| Command | Does | Needs | Network |
|---|---|---|---|
| `./dev setup [--force]` | Creates `.venv` on Python 3.12 with CI's `test` job install, by pip: `requirements.lock`, then `-e '.[test]'`. Rebuilt when `requirements.lock`, `pyproject.toml` or the tree's path changes | uv, git | every rebuild (pip clones vuoro from github.com; PyPI on first use; Python 3.12 if uv has none) |
| `./dev check [FILE] [-k EXPR] [pytest args]` | The named tests; with no file or `-k`/`-m`, a fast subset | environment | no |
| `./dev test [pytest args]` | CI's `test` job as `ci.yaml` has it: full pytest, then the Helm check. With arguments, `python -m pytest` with them and nothing else. Serial, about 13 minutes | helm; Docker Compose CLI for one render test; [host requirements](#host-requirements-for-dev-test) | no |
| `./dev pg [JOB...] [-- pytest args]` | CI's PostgreSQL jobs (`--list`) on disposable containers that are removed afterwards | Docker daemon | first use only (`postgres:16.14`, Garage image) |
| `./dev smoke [--keep]` | Installs a throwaway local platform, starts API and worker on a free loopback port, runs one synthetic job, checks the result against its recorded SHA-256, stops, then runs the synthetic landing tests through bare Git and the fake broker | environment | no |
| `./dev helm [args]` | `scripts/validate_deployment.py` | helm (CI uses v4.3.1; another local version is used as it is) | no |

pip is used, not `uv pip`, because uv replaces the locked `vuoro-service` wheel
with a git build from `pyproject.toml`. Every command uses the same `.venv` with
the `test` extra only, as CI's `test` job does. A PostgreSQL job that asks for
`.[test,retention]` is accepted while `retention` lists nothing that `test` does
not; otherwise `./dev pg` stops.

No command needs a GPU or a provider credential.

## What comes from CI, and what stops the tool

`./dev test` and `./dev pg` read `.github/workflows/ci.yaml` through
`scripts/dev_ci.py`. From the `test` job come its test and check steps; from the
PostgreSQL jobs the image, password, port, socket volume, job variables, database
setup scripts and test commands.

Anything else in those jobs stops the command, naming the job and the item: an
unknown or changed step or action; workflow, job or step `env`,
`working-directory`, `shell` or another unlisted key; another service, service
variable, option or install; `${{ }}` outside the diagnostics upload; an added,
renamed or removed job; a connection string whose port or socket the tool would
not rewrite. `contract-support` is only checked for having no service.
Accepted but not reproduced: checkout, Python and Helm setup actions, the
diagnostics upload, `permissions`, `runs-on` and `timeout-minutes` (no time limit
applies locally). `tests/test_dev_entrypoint.py` reads the real workflow, so a
change the tool cannot follow also fails CI's `test` job.

Steps that prepare the CI host with `sudo` are never run. They are recognised by
their exact text, and `./dev test` runs only their final unprivileged probe.

## Host requirements for `./dev test`

- Bubblewrap (`bwrap`) and git on `PATH`, with unprivileged user namespaces
  allowed. On Debian or Ubuntu install `bubblewrap`. On NixOS put it on `PATH`
  for the command: `nix shell nixpkgs#bubblewrap -c ./dev test`.
- A user systemd manager (`systemd-run --user`, as in a normal login session) on
  cgroup v2 that can delegate cpu, memory and pids, with swap limited to zero.
  NixOS and current distributions do this by default; if NixOS does not, set
  `systemd.services."user@".serviceConfig.Delegate = "cpu memory pids";`.

If a probe fails, `./dev test` stops before any test and prints the probe, its
error and the fix. `./dev check tests` runs the suite without that requirement;
coordinator sessions are then skipped or fail.

## PostgreSQL jobs

`./dev pg` replaces only the published port and socket directory so that runs do
not collide. `work-projection-postgresql` (5432) and
`execution-owner-postgresql` (55439) keep CI's port because their tests accept no
other: a second worktree waits for the first, and the job fails at once if
something else holds the port. The lock for that is
`/tmp/sovite-dev-port-<port>.lock`, shared by all clones on the machine; the
empty file stays behind.

The work-projection job runs under CI's supervisor, which discards pytest output;
a failure leaves its diagnostics directory in `/tmp` and prints the failing tests.

Ctrl-C, SIGTERM and SIGHUP stop the tests and remove the database, normally
within a few seconds. During `docker run` and the removal itself they take
effect once that call returns, and nothing is printed while it waits. Each call
is given up after 120 s, so with a Docker daemon that hangs an interrupt can
take 240 s to act, or 360 s in the two jobs that also run `docker exec`; further
interrupts do not shorten it. A removal that times out leaves the container and
the job's work directory in `/tmp`. A run ended with SIGKILL, or whose
`docker run` failed or timed out, can leave a `sovite-dev-pg-*` container (and after SIGKILL its test
process). The next `./dev pg` in the same checkout removes the container. It
removes only containers whose lock file in `.state/dev-pg/` is in that checkout
and unheld (after a reboot, never a running or paused one). A lock file whose
container never appeared stays as an empty file. If you delete a worktree first,
remove them yourself: `docker ps -a --filter label=sovite.dev.lock`.

## What `./dev test` skips

The main job has no database, so PostgreSQL cases skip there; `./dev pg` runs the
ones CI runs. Codex 0.166.0 compatibility tests need
`SOVITE_CODEX_COMPAT_EXECUTABLE`, and the native supervisor containment tests
need their own disposable fixture. `./dev` removes inherited `SOVITE_*` and `PG*`
variables, so run those directly with `.venv/bin/python -m pytest`.

The CI `contract-support` job (Nix and a pinned Vuoro checkout) is not covered.

## Audit scale regression

On Linux with Docker, run the disposable PostgreSQL benchmark from the checkout.

```sh
AUDIT_SCALE_ROWS=1000000 ./dev pg resource-targets -- -k audit_scale -s
```

Choose any large size above 10,000. CI uses 20,000. The first case upgrades
schema 6 with 10,000 rows. The second upgrades the current schema without the
lookup index. Both use a separate DML-only runtime role. The fixture streams
hashed rows through COPY, generates as many execution operations in SQL and
checks the entire committed chain before timing. Each measurement resets
Linux's process RSS high-water mark and includes the Python test harness,
client and server in one process. It excludes PostgreSQL and fixture setup.
Timings include SQL capture. The single-sample regression limits allow for
runner noise (5x plus 50 ms, below twice baseline RSS and below 384 MiB).
The SQL assertions separately check query shape and actual LIMIT arguments.
