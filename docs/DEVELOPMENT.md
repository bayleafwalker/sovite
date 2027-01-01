# Development environment

Run from the root of any checkout or worktree. Every command except `help` first
makes sure this tree's own `.venv` is current, so a fresh worktree needs no
separate step. Nothing is installed system-wide (uv keeps its Python builds and
package cache in your home directory).

| Command | Does | Needs | Network |
|---|---|---|---|
| `./dev setup [--force]` | Creates `.venv` on Python 3.12: `requirements.lock`, then `-e '.[test,retention]'`, as CI does. Rebuilt when `requirements.lock`, `pyproject.toml` or the tree's path changes | uv, git | first use only (PyPI, github.com, Python 3.12 if uv has none) |
| `./dev check [FILE] [-k EXPR] [pytest args]` | The named tests; with no file or `-k`/`-m`, a fast subset | environment | no |
| `./dev test [pytest args]` | CI's `test` job: `python -m pytest`, then the Helm check (skipped when you pass pytest args). Serial, about 13 minutes | helm; Docker Compose CLI for one render test | no |
| `./dev pg [JOB...] [-- pytest args]` | CI's PostgreSQL jobs (`--list`) on disposable containers that are removed afterwards | Docker daemon | first use only (`postgres:16.14`, Garage image) |
| `./dev smoke [--keep]` | Installs a throwaway local platform, starts API and worker on a free loopback port, runs one synthetic job, checks the result against its recorded SHA-256, stops | environment | no |
| `./dev helm [args]` | `scripts/validate_deployment.py` | helm (CI uses v4.3.1) | no |

No command needs a GPU or a provider credential.

## PostgreSQL jobs

`./dev pg` reads the jobs, variables, database setup and test commands from
`.github/workflows/ci.yaml`; a step it does not recognise is an error. It
replaces only the published port and socket directory so that runs do not
collide. `work-projection-postgresql` (5432) and `execution-owner-postgresql`
(55439) keep CI's port because their tests accept no other: a second worktree
waits for the first, and the job fails at once if something else holds the port.

The work-projection job runs under CI's supervisor, which discards pytest output;
a failure leaves its diagnostics directory in `/tmp` and prints the failing tests.

Ctrl-C, SIGTERM and SIGHUP stop the tests and remove the database. A run ended
with SIGKILL cannot clean up: its test process and `sovite-dev-pg-*` container
stay behind. The next `./dev pg` removes the container.

## What `./dev test` skips

The main job has no database, so PostgreSQL cases skip there; `./dev pg` runs the
ones CI runs. Codex 0.166.0 compatibility tests need
`SOVITE_CODEX_COMPAT_EXECUTABLE`, and the native supervisor containment tests
need their own disposable fixture. `./dev` removes inherited `SOVITE_*` and `PG*`
variables, so run those directly with `.venv/bin/python -m pytest`.

The CI `contract-support` job (Nix and a pinned Vuoro checkout) is not covered.
