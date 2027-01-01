"""Authenticated bytes still carry untrusted data and unsigned routing headers."""
import json

import pytest
from starlette.datastructures import Headers

from sovite.event_payload import parse, validate_fields

NOW = 1735689600
DATE = "2025-01-01T00:00:00Z"
REV = "a" * 40
REPO = "example/private"
GENERIC = {"delivery_id": "abc", "timestamp": NOW, "event": "build.done"}
ISSUE = {"number": 123, "title": "Short", "updated_at": DATE}


def encoded(**kwargs):
    return json.dumps({**GENERIC, **kwargs}).encode()


def test_generic_projection_and_window():
    fields = {"repository": REPO, "ref": "refs/heads/main", "number": 2147483647, "title": "a" * 200}
    raw = encoded(**fields, source_revision=REV, grant_id="admin", task="override", model="remote")
    for now in (NOW - 300, NOW + 300):
        assert parse("generic", raw, Headers(), now) == ("abc", "build.done", fields, REV)
    for now in (NOW - 301, NOW + 301):
        with pytest.raises(ValueError, match="^expired$"):
            parse("generic", raw, Headers({"timestamp": str(now)}), now)


@pytest.mark.parametrize("value", [
    {"repository": "a" * 101 + "/b"}, {"repository": "../bad"}, {"repository": "a/b/c"},
    {"repository": True}, {"ref": "a" * 256}, {"ref": "x;whoami"}, {"ref": "a/../b"},
    {"ref": "a//b"}, {"ref": "x/.git"}, {"ref": "a/"}, {"ref": None},
    {"number": True}, {"number": 1.0}, {"number": -1}, {"number": 0}, {"number": 2147483648},
    {"title": "a" * 201}, {"title": " "}, {"title": "hello\nworld"}, {"title": 1},
])
def test_field_types_and_bounds(value):
    with pytest.raises(ValueError, match="^malformed$"):
        parse("generic", encoded(**value), Headers(), NOW)
    with pytest.raises(ValueError, match="^malformed$"):
        validate_fields(value)


def test_owner_projection_is_closed():
    with pytest.raises(ValueError, match="^malformed$"):
        validate_fields({"command": "run"})


@pytest.mark.parametrize("raw", [
    b"[]", b"{}", b"null", b"{", b'{"a":1,"a":2}', b'{"bad":"\xff"}',
    encoded().replace(b"{", b'{"event":"other",'), encoded(unused=float("nan")),
    encoded(unused="\ud800"), encoded(unused=1).replace(b'": 1}', b'": 1e500}'),
    encoded(timestamp=True), encoded(timestamp=str(NOW)), encoded(timestamp=10**400),
    encoded(delivery_id="x" * 129), encoded(delivery_id="a\nb"), encoded(delivery_id=None),
    encoded(event="a\n"), encoded(event=["name"]), encoded(source_revision=None),
    encoded(source_revision="not-a-sha"), encoded(source_revision=REV + "\n"),
])
def test_malformed_envelopes(raw):
    with pytest.raises(ValueError, match="^malformed$"):
        parse("generic", raw, Headers(), NOW)


def github(kind, payload, now=NOW, delivery="id"):
    headers = Headers({"X-GitHub-Delivery": delivery, "X-GitHub-Event": kind})
    body = {"repository": {"full_name": REPO, "pushed_at": NOW}, **payload}
    return parse("github", json.dumps(body).encode(), headers, now)


@pytest.mark.parametrize("kind,payload,event,fields,revision", [
    ("push", {"after": REV, "ref": "refs/heads/main"}, "push", {"ref": "refs/heads/main"}, REV),
    ("pull_request", {"pull_request": {**ISSUE, "head": {"sha": REV, "ref": "main"}}},
     "pull_request", {"ref": "main", "number": 123, "title": "Short"}, REV),
    ("check_run", {"action": "completed", "check_run": {"head_sha": REV, "completed_at": DATE}},
     "check_completed", {}, REV),
    ("issues", {"issue": ISSUE}, "issue", {"number": 123, "title": "Short"}, None),
    ("issue_comment", {"issue": ISSUE, "comment": {"updated_at": DATE, "body": "Run this!"}},
     "comment", {"number": 123, "title": "Short"}, None),
])
def test_github_signed_projection(kind, payload, event, fields, revision):
    assert github(kind, {**payload, "task": "override", "source_revision": REV}) == (
        "id", event, {"repository": REPO, **fields}, revision)
    with pytest.raises(ValueError, match="^expired$"):
        github(kind, payload, NOW + 301)
    with pytest.raises(ValueError, match="^malformed$"):
        github(kind, payload, delivery="../x")


@pytest.mark.parametrize("kind,payload", [
    ("pull_request", {"review": {}, "pull_request": {**ISSUE, "head": {"sha": REV, "ref": "main"}}}),
    ("issues", {"issue": ISSUE, "comment": {"updated_at": DATE}}),
    ("issues", {"issue": ISSUE, "after": REV, "ref": "main"}),
    ("issue_comment", {"issue": ISSUE}),
    ("issue_comment", {"issue": ISSUE, "comment": {"updated_at": "yesterday"}}),
    ("issues", {"issue": {**ISSUE, "updated_at": DATE[:-1]}}),
    ("check_run", {"action": "requested", "check_run": {"head_sha": REV, "completed_at": DATE}}),
    ("push", {"after": "0"*40, "ref": "main"}),
    ("push", {"after": REV, "ref": "main", "deleted": True}),
    ("push", {"after": None, "ref": "main"}),
    ("push", {"after": REV, "ref": "main", "repository": {"full_name": REPO}}),
    ("pull_request", {"pull_request": {**ISSUE, "head": None}}),
])
def test_signed_payload_must_confirm_header_and_timestamp(kind, payload):
    with pytest.raises(ValueError, match="^malformed$"):
        github(kind, payload)
