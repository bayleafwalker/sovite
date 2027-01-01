# Working in this repository

Use `./dev` from your own checkout or worktree; it builds `.venv` there itself.

- `./dev check [tests/test_x.py] [-k EXPR]` while iterating (no argument: fast subset)
- `./dev test` before handing off (CI's main job); `./dev pg [JOB]` for database changes
- `./dev smoke` for an end-to-end run; `./dev helm` for chart changes

Prerequisites, network use and limits: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
