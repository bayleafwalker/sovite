"""Authenticated bytes still carry untrusted data and unsigned routing headers."""
import json
from dataclasses import astuple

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
    delivery = parse("generic", raw, Headers())
    assert astuple(delivery)[:4] == ("abc", "build.done", fields, REV)
    for offset in (-300, 300):
        assert not delivery.expired(NOW + offset)
    for offset in (-301, 301):
        assert delivery.expired(NOW + offset)


@pytest.mark.parametrize("value", [
    {"repository": "a" * 101 + "/b"}, {"repository": "../bad"}, {"repository": "a/b/c"},
    {"repository": True}, {"ref": "a" * 256}, {"ref": "x;whoami"}, {"ref": "a/../b"},
    {"ref": "a//b"}, {"ref": "x/.git"}, {"ref": "a/"}, {"ref": None},
    {"number": True}, {"number": 1.0}, {"number": -1}, {"number": 0}, {"number": 2147483648},
    {"title": "a" * 201}, {"title": " "}, {"title": "hello\nworld"}, {"title": 1},
])
def test_field_types_and_bounds(value):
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
        parse("generic", raw, Headers())


def github(kind, payload, delivery="id"):
    headers = Headers({"X-GitHub-Delivery": delivery, "X-GitHub-Event": kind})
    body = {"repository": {"full_name": REPO, "pushed_at": NOW}, **payload}
    return parse("github", json.dumps(body).encode(), headers)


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
    delivery = github(kind, {**payload, "task": "override", "source_revision": REV})
    assert astuple(delivery)[:4] == (
        "id", event, {"repository": REPO, **fields}, revision)
    assert delivery.expired(NOW + 301)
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
    ("push", {"after": REV, "ref": "main", "pull_request": {}}),
    ("push", {"after": None, "ref": "main"}),
    ("push", {"after": REV, "ref": "main", "repository": {"full_name": REPO}}),
    ("pull_request", {"pull_request": {**ISSUE, "head": None}}),
])
def test_signed_payload_must_confirm_header_and_timestamp(kind, payload):
    with pytest.raises(ValueError, match="^malformed$"):
        github(kind, payload)


@pytest.mark.parametrize("event,kind,action,association,ref,default,widen", [
    ("comment", "issue_comment", "created", "MEMBER", None, True, {}),
    ("comment", "issue_comment", "created", "NONE", None, False, {"sender_associations": ["NONE"]}),
    ("comment", "issue_comment", "edited", "OWNER", None, False, {"actions": ["edited"]}),
    ("comment", "issue_comment", "deleted", "COLLABORATOR", None, False, {"actions": ["deleted"]}),
    ("issue", "issues", "opened", "NONE", None, True, {}),
    ("issue", "issues", "labeled", "NONE", None, False, {"actions": ["labeled"]}),
    ("pull_request", "pull_request", "opened", "NONE", None, True, {}),
    ("pull_request", "pull_request", "reopened", "OWNER", None, True, {}),
    ("pull_request", "pull_request", "synchronize", "NONE", None, True, {}),
    ("pull_request", "pull_request", "closed", "NONE", None, False, {"actions": ["closed"]}),
    ("pull_request", "pull_request", "labeled", "NONE", None, False, {"actions": ["labeled"]}),
    ("push", "push", None, None, "refs/heads/@types/example#1", False,
     {"refs": ["refs/heads/main", "refs/heads/@types/example#1"]}),
])
def test_github_selectors(event, kind, action, association, ref, default, widen):
    from sovite.recipe_events import _match
    obj = {**ISSUE, "author_association": association, "user": {"id": 8}, "title": "x"*500}
    payload = {"action": action, "sender": {"id": 8}}
    if event == "push":
        payload.update(after=REV, ref=ref)
    elif event == "pull_request":
        payload["pull_request"] = {**obj, "head": {"ref": "fix/@types/a#1", "sha": REV}}
    else:
        payload["issue"] = obj
        if event == "comment":
            payload["comment"] = obj

    def matches(**selectors):
        rule = {"source": "forge", "event": event, "repository": REPO, **selectors}
        recipe = {"event_binding": rule}
        return _match({"operator_recipes": [recipe]}, "forge", github(kind, payload), "github") is recipe

    assert matches() is default
    assert matches(**widen)
    if ref:
        assert not matches(refs=["refs/heads/main"])
    else:
        assert not matches(**widen, refs=["other"])
        assert not matches(**{**widen, "sender_associations": ["FIRST_TIMER"]})
        payload["sender"]["id"] = 9
        assert not matches(**{**widen, "sender_associations": [association]})


@pytest.mark.parametrize("head,base,allowed", [
    ("main", "release", False), ("topic", "main", True), ("main", None, False),
])
def test_pull_request_refs_select_base_only(head, base, allowed):
    from sovite.recipe_events import _match

    pr = {**ISSUE, "head": {"sha": REV, "ref": head}, "author_association": "NONE"}
    if base:
        pr["base"] = {"ref": base}
    delivery = github("pull_request", {"action": "opened", "pull_request": pr})
    recipe = {"event_binding": {"source": "forge", "event": "pull_request",
                                "repository": REPO, "refs": ["main"]}}
    assert (_match({"operator_recipes": [recipe]}, "forge", delivery, "github") is recipe) == allowed
    assert delivery.fields["ref"] == head


def test_title_controls_and_unicode_sequences():
    validate_fields({"title": "a\u202f中\u3000b\u2009soft\u00adhyphen\u200c👩\u200d💻"
                              "🏴\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f"})
    for code in (*range(32), *range(127, 160), 0x61C, 0x200E, 0x200F,
                 *range(0x202A, 0x202F), *range(0x2066, 0x206A)):
        with pytest.raises(ValueError):
            validate_fields({"title": f"a{chr(code)}b"})
