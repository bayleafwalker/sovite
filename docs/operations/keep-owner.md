# Private Keep C0 owner

The optional [direct synthetic C0 Sessions owner](direct-c0.md) uses the same protected scope and receipt authority through a dedicated exact admitted lease.

Keep provides the current scope and protected material receipts required by the
existing private interactive-session owner. The first concrete profile supports
one explicitly enrolled private synthetic C0 target on a local owner store or
an explicitly enrolled owner-only Garage 2.5 material store.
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
binding digest, runtime attempt and kind itself. It persists the exact immutable
receipt write intent before writing canonical material with its SHA-256. A
second owner transaction rechecks the same current session and enrollment,
serializes the exact write, verifies the stored artifact and activates the
receipt. An unresolved intent conveys no read authority. An exact retry can
complete an intent using the same digest and material; a changed payload under
the same receipt ID is refused. Replaying a committed receipt observes verified
stored material. Missing, changed, oversized, unprotected, or withdrawn material
cannot establish a receipt. No replay reconstructs a missing committed receipt.
Revocation of an individual receipt prevents new use, and withdrawal of the
scope prevents every use.

The protected namespace is `keep/<receipt_id>/<sha256>.json`. In the filesystem
profile the namespace is under the existing owner artifact root. The root and
dedicated subdirectories require owner-only access, with regular owner-only
material files. The write and directory entries
are synced before the receipt transaction can commit. Reads are bounded to 4 KiB
and verify the content SHA-256 and exact material envelope before returning
receipt metadata. The existing result API accepts only its `results/` namespace.
No content, artifact key or lease secret enters the browser, audit detail or
Castle operation. The effective lease/enrollment deadline is rechecked after
storage access. The existing `ScopeResolver.receipt` contract and interactive
owner independently validate the resulting metadata against the requested turn
or checkpoint operation. The local store remains the default. Maintain private
backups and retention of both the owner rows and material files. Unreferenced files and unresolved write
intents need the designated owner's retention process.

## Explicit C0 composition

Use an installed Sovite control DB and owner artifact store. A site-owned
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
keep = KeepScopeOwner.from_env(platform)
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

## Dedicated Garage material storage

For an installation whose ordinary Job results already use Garage, configure a
separate bucket and static access key for Keep. The Keep-specific transport
permits only the `keep/<receipt_id>/<sha256>.json` namespace, a fixed origin,
bucket and region. It never uses the ordinary result store's credential or the
ambient SDK credential chain. The ordinary `results/` API and its storage
configuration remain separate; the composition rejects the result bucket or a
reused static result access-key identity. The dedicated key needs read and write
permission only on its Keep bucket, no bucket ownership or administrative
credential. The site's designated storage owner provisions this key and bucket
and ensures the canonical Keep owner database is their exclusive writer. Castle
receives no storage credential. Use a private, network-scoped HTTPS origin with
an explicit CA trust root. The C0 development fixture alone allows an explicitly
opted-in fixed loopback HTTP address.

| Setting | Owner-provisioned value |
| --- | --- |
| `SOVITE_KEEP_MATERIAL_BACKEND` | `s3` (explicit) |
| `SOVITE_KEEP_S3_ENDPOINT` | Fixed HTTPS origin of the private Garage S3 service |
| `SOVITE_KEEP_S3_BUCKET` | Dedicated Keep bucket, different from Job results |
| `SOVITE_KEEP_S3_REGION` | Exact Garage region |
| `SOVITE_KEEP_S3_CREDENTIAL_FILE` | Owner-only regular local file, mode 0600 or 0400 |
| `SOVITE_KEEP_S3_CA_FILE` | Explicit peer CA PEM file |
| `SOVITE_KEEP_S3_EXCLUSIVE_WRITER` | `1`, only after dedicated owner write authority is provisioned |
| `SOVITE_KEEP_S3_LOOPBACK_FIXTURE` | `1` only for isolated `http://127.0.0.1:<port>` fixture, no CA file |

The credential file contains exactly `access_key_id` and `secret_access_key` for
the provisioned Garage key. Do not copy it into the recipient or publish it in
source. The scope enrollment revision binds a fingerprint of the owner, target,
fixed origin, bucket, region, access-key identity and pinned trust root. This
prevents a changed store context from acquiring an existing worker attempt's
scope. Withdraw the old enrollment before changing the store/key context, then
admit a fresh authorized worker attempt. Scope and receipt withdrawal can run
with the enrolled configuration during a storage outage. Current scope and
receipt access require online bucket availability.

The qualified Garage version is `2.5.0`, image
`dxflrs/garage:v2.5.0@sha256:677e5b758e4425a325b811c425c026bf35a4bf42f7ddbaa773de3f4fd779a5a5`.
The disposable fixture demonstrated that this version accepts but does **not**
enforce `If-None-Match: *` on a PUT. Therefore material creation requires the
exclusive owner credential and the canonical database authority lock. The owner
first reads the exact content-addressed key. An existing verified object is
observed without rewriting. Only an authoritative bounded `NoSuchKey` permits
an upload. The signed request includes the conditional header, declared
SHA-256 checksum and metadata, and the response checksum and subsequent exact
readback are verified. No ambiguous response, corrupt existing bytes, wrong
metadata, wrong checksum or unknown namespace is taken as absence. A lost
successful response retains the database intent; an exact retry can observe the
same object, and the active receipt remains unavailable until confirmed. The
exclusive-writer requirement is a genuine placement prerequisite because this
Garage version cannot supply atomic create-if-absent against uncontrolled
concurrent writers. Site storage administers and independently protects the
bucket and its credential. This profile does not qualify a shared write bucket.

Remote GET requires one declared bounded Content-Length, exact media type,
server SHA-256 checksum and owner metadata, and a matching actual content hash.
No redirect, response decompression, chunked body, arbitrary bucket/key, ambient
proxy or automatic retry is accepted. A hard 400 ms wall deadline covers each
entire signed read, bucket observation, or combined absence check/upload/readback.
The existing owner and Castle permit additionally bound use by the effective
lease and enrollment deadline. The private HTTPS proxy must preserve the tested
content length and checksum headers. Live TLS topology and storage placement
are site qualification prerequisites. The local fixture's generated credential,
container, network and temporary storage are destroyed after tests.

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
SOVITE_TEST_KEEP_GARAGE=1 pytest -s tests/test_keep_s3.py
```

Set `SOVITE_TEST_POSTGRES_URL` to an owned disposable PostgreSQL instance for both
owner database backends. The Garage suite requires the exact cached image and
authorized disposable Docker access; it does not pull an alternate version.
It checks the actual conditional PUT limitation, mutually isolated bucket keys,
content-addressed storage, lost response recovery from the durable write intent,
ordinary result storage, exact checksum and non-overwrite behavior, total remote
deadlines, and composed Keep/Castle owner paths. The tests compose the actual Keep and Castle owner
ASGI paths with private filesystem persistence, current Job leases, enrollment
concurrency, owner recreation, genuine material tampering and removal, digest,
class, attempt and scope checks, revocation and expiry. A trusted synthetic
checkpoint writer covers exact operation-bound material and receipt withdrawal.
The tests do not establish live TLS, SIG, providers or real checkpoint recovery.
