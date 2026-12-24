# Private Keep C0 owner

Keep provides the current scope and protected material receipts required by the
existing private interactive-session owner. The first concrete profile supports
one explicitly enrolled private synthetic C0 target on the local owner store.
It can be composed with the [Castle C0 recipient](castle-recipient.md) to exercise
receipt-only turns. The default control application still reports interactive
sessions unavailable until the site explicitly composes both owners. There is no
new public input or checkpoint endpoint.

## Authority and persistence

A trusted site owner chooses `owner_id` and `target_id` at composition. The
owner creates an enrollment only for a currently started demo Job submitted by
the authenticated operator identity, with exact generation and worker attempt,
public C0 rank, C0 input and output classes and no tools or provider route. The
existing session owner's execution binding is reused, including the actual
worker identity, lease fence digest, execution deadline, current policy, grant
and cancellation checks. The resource gateway retains its separate scoped
execution authority. Keep does not grant resource access.

One enrollment belongs to one exact Job worker attempt and fence, even across
different target or owner IDs. The owner derives its scope ID and immutable
revision from the enrolled binding, owner, target, principal and validity
window. It commits enrollment and the attempt index in the existing owner DB
under the authority lock and emits a bounded audit event. Repeated enrollment
with identical parameters observes the existing record. Changed enrollment
parameters or an alternative owner/target on the same worker attempt refuse.
Expiry is fixed at creation, bounded by the current execution deadline, and
current effective validity also requires a live worker lease. Scope inhibit and
revoke are monotonic. A new enrollment requires a fresh authorized worker
attempt. The resolver rechecks the exact scope, current lease, current policy
and availability of the private artifact root before returning metadata.

The local owner issues a fixed C0 fixture input for an exact currently active
session, revision and runtime attempt. Its idempotency key derives an exact
receipt ID. The owner computes the data class, scope, Job and attempt, actual
binding digest, runtime attempt and kind itself. It writes the canonical material
envelope and computes its SHA-256 using the existing `ArtifactStore`, then
commits the exact receipt metadata in the owner DB. Duplicate issuance with the
same identity observes a verified stored artifact. Missing, changed, oversized,
unprotected, or withdrawn material cannot establish a receipt. A failed database
commit may leave an unreferenced private file and never yields an accepted
receipt. No replay reconstructs missing material. Revocation of an individual
receipt prevents new use, and withdrawal of the scope prevents every use.

The protected namespace is `keep/<receipt_id>/<sha256>.json` under the existing
owner artifact root. The root and dedicated subdirectories require owner-only
access, with regular owner-only material files. The write and directory entries
are synced before the receipt transaction can commit. Reads are bounded to 4 KiB
and verify the content SHA-256 and exact material envelope before returning
receipt metadata. The existing result API accepts only its `results/` namespace.
No content, artifact key or lease secret enters the browser, audit detail or
Castle operation. The effective lease/enrollment deadline is rechecked after
storage access. The existing `ScopeResolver.receipt` contract and interactive
owner independently validate the resulting metadata against the requested turn
or checkpoint operation. The C0 profile restricts the store to the filesystem;
S3 and other remote storage require separate bounded read/availability and
retention qualification. Maintain private backups and retention of both the
owner rows and material files. Unreferenced files need the designated owner's
retention process.

## Explicit C0 composition

Use an installed Sovite control DB and filesystem artifact store. A site-owned
control factory can explicitly compose the following objects over the same
`Platform` instance. Supply the actual fixed IDs and the previously provisioned
recipient trust root and dedicated credential. No default application changes.

```python
from sovite.api import create_app
from sovite.castle_client import CastleSupervisorClient, pinned_ca
from sovite.interactive_sessions import InteractiveSessionOwner
from sovite.keep_owner import KeepScopeOwner
from sovite.service import Platform
from sovite.settings import Settings

settings = Settings.from_env()
platform = Platform(settings)
keep = KeepScopeOwner(platform, owner_id=owner_id, target_id=target_id)
castle = CastleSupervisorClient(recipient_origin, recipient_token,
                               verify=pinned_ca(recipient_ca_path))
app = create_app(settings, platform,
                 interactive_session_owner=InteractiveSessionOwner(castle, keep))
```

The same explicit composition is available as
`uvicorn sovite.keep_owner:create_c0_app --factory` with the fixed
`SOVITE_KEEP_OWNER_ID`, `SOVITE_KEEP_TARGET_ID`,
`SOVITE_CASTLE_RECIPIENT_ORIGIN`, `SOVITE_CASTLE_RECIPIENT_CA`, and the two
already dedicated Castle credentials. Run only on the private control service
with its existing authenticated HTTPS configuration.

The site's existing owner service provides the real DB and artifact credentials.
Do not move these credentials into Castle. Keep CLI mutations are trusted local
owner operations with actual owner database and store access, no remote owner
API or caller-provided digest/attestation. Set `SOVITE_KEEP_OWNER_ID` and
`SOVITE_KEEP_TARGET_ID` to the same explicitly configured values used in the
control factory. Select a started synthetic C0 operator Job under a C0 grant.

```sh
python -m sovite.keep_owner enroll --job "$job_id" --generation "$generation" --attempt "$job_attempt"
python -m sovite.keep_owner issue-fixture-input --session "$session_id" --revision "$revision" --key "$input_key"
python -m sovite.keep_owner inhibit-scope --scope "$scope_id"
python -m sovite.keep_owner revoke-scope --scope "$scope_id"
python -m sovite.keep_owner revoke-receipt --receipt "$receipt_id"
```

Enrollment returns the target, owner, exact enrollment revision, scope ID,
Job generation and attempt, and expiry. Enter the returned enrollment revision
and target in the existing Sessions console. Attach the synthetic resident.
The input command returns only the owner-issued receipt ID and SHA-256 for the
current active session revision. Submit those in the protected turn form, then
close the synthetic resident. Withdrawing the scope or grant, cancellation or
lease/owner expiry prevents further turns and the independent Castle watchdog
removes its resident. The console remains a lifecycle fixture with no PTY,
inference or native checkpoint claims.

## Checkpoints and continuation

There is a trusted backend-only fixture checkpoint writer. Its input is a
bounded synthetic counter state created by an actual synthetic backend, and
an exact already-pending suspend operation. The writer derives the checkpoint
receipt identity and all lineage fields from current persisted owner state. It
refuses outside that operation, on a different attempt, or on conflicting
material. The interactive owner checks the current receipt before acknowledging
suspend and again before a fresh runtime attempt. The concrete Castle recipient
cannot request suspend or resume, so the fixture checkpoint writer cannot issue
a checkpoint in that profile. Tests use an explicitly injected separate
synthetic checkpoint backend to demonstrate material persistence and cold
successor lineage only.

A real isolated SIG or Substrate checkpoint producer and authorized protected
reader require their own owner composition and live qualification. The existing
[pilot](../runtime-pilot.md) has fixed synthetic guests and independently observed
sandbox identity and cleanup. SIG's backing pod is removed on pause and its
current pilot has no persistent checkpoint volume. A real portable checkpoint
must retain exact source/work/session/attempt lineage, class, current scope and
reader authorization, and be restored only under fresh execution/resource and
provider authority. No old snapshot confers access. Live isolation, recovery,
checkpoint retention, scoped reader transport and multi-host qualification remain
unavailable in this source-only profile.

## Verification

```sh
pytest tests/test_keep_owner.py tests/test_castle_recipient.py tests/test_interactive_sessions.py tests/test_result_access.py tests/test_output_integrity.py
```

Set `SOVITE_TEST_POSTGRES_URL` to an owned disposable PostgreSQL instance for both
owner database backends. The tests compose the actual Keep and Castle owner
ASGI paths with private filesystem persistence, current Job leases, enrollment
concurrency, owner recreation, genuine material tampering and removal, digest,
class, attempt and scope checks, revocation and expiry. A trusted synthetic
checkpoint writer covers exact operation-bound material and receipt withdrawal.
The tests do not establish live TLS, SIG, providers or real checkpoint recovery.
