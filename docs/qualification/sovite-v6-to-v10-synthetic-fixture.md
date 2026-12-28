# Sovite schema 6 to 10 synthetic fixture qualification

Run date: 2026-12-24. This is a local disposable fixture result and complements
the site maintenance gate in
`/projects/dev/appservice/docs/runbooks/sovite23-pre-migration-backup.md`.
It does not qualify production backup, site rollback, or production application
behavior.

## Images and isolation

- Old runtime: `192.168.20.221:5000/sovite-platform@sha256:1d126931eb4a57f2354b5cc29c35b20a718e0d48f15598d9d71acbc580d94ea9`
  (local tag `0.1.23-replay-pull-20261223`; embedded migration versions 1–6).
- Candidate: `192.168.20.221:5000/sovite-platform-candidate@sha256:58dee4a2bc82c285845e5e77f5aa6beb4280570572b2b9a99e391a9c259a006e`
  (revision `00916e7faf92db9b238607c9f5693814e2d53435`; embedded versions 1–10).
- Database: local `postgres:17.11-alpine`, image ID and repo digest
  `sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24`.
- Docker network was `--internal`; each application one-shot had no published
  port, no external network, read-only root, 32 MiB `/tmp`, 768 MiB memory and
  0.6 CPU. PostgreSQL containers had the same memory/CPU caps. The synthetic
  DB password was created for this fixture only.

## Procedure and result

1. Started PostgreSQL on a uniquely named internal Docker network and ran the
   old image's `sovite db migrate`. `sovite db check` reported compatible,
   schema version 6.
2. With no application producer running, used the old image's `Database`,
   `Job`, `ArtifactStore`, and audit implementation to write three clearly
   synthetic completed job rows, fixed synthetic receipts, private JSON
   artifacts, artifact SHA-256 values, and three chained `job.completed`
   audit events. Artifact reads matched all stored digests; audit verification
   returned valid with three events.
3. Restored a PostgreSQL custom dump and a copy of the artifact volume into
   distinct clone resources. Before migration, the old image checked the clone
   as schema 6; all three IDs, receipts and artifact digests matched, and the
   audit chain verified.
4. Ran `sovite db migrate` from the exact candidate image on that clone. It
   reported compatible, schema version 10. Candidate `Database.check()` passed;
   21 `program_*` v10 tables existed. The three job IDs, receipts, stored and
   reread artifact digests were unchanged, and the audit chain still verified
   with the same head hash.
5. Negative control: ran old-image `sovite db check` against the migrated
   clone. It exited 1 with `database_schema_newer` as expected.
6. Restored the untouched schema-6 database and its matching artifact volume
   to fresh, distinct rollback resources. The old image check passed at schema
   6; all three receipts, artifacts and audit events verified.
7. Removed only the three named fixture containers, the named internal
   network, and its six labeled volumes. No prune command was used. Both
   supplied Sovite images and the PostgreSQL image were retained.

The audit result proves local hash-chain integrity only; it is not an external
checkpoint against replacement of the whole history.

## Limits

Synthetic completed records were assembled with the old image's persistence
and artifact code, rather than admitted and completed through its HTTP API and
worker. The fixture therefore qualifies the actual PostgreSQL 6-to-10 DDL,
data/artifact pair preservation, schema incompatibility negative control, and
restore-to-old-image path. It does not qualify live request handling, worker
execution, or a full product-level job lifecycle.

This schema has no route-preference table; saved route preferences are not a
database migration surface here. Operator recipes are bundle configuration,
not rows in the v10 tables. No recipe or route preference was activated or
exercised. A follow-up product-level smoke would need a wholly synthetic valid
bundle and the old/candidate service and worker entrypoints.

This result is not the site-owned coherent backup gate and makes no claim that
production data or its rollback have been qualified. Continue to require the
site runbook's producer fence, coherent pair restore/readback, and independent
maintenance approval before any production schema change.
