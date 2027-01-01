"""Decode authenticated webhook bytes into a small, untrusted event vocabulary."""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime

from starlette.datastructures import Headers

from .hosting import bounded_json
from .policy import ID

FIELDS = frozenset({"repository", "ref", "number", "title"})
_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
REPOSITORY = _NAME + r"/(?=[A-Za-z0-9_.-]{1,100}$)\.?" + _NAME


@dataclass(frozen=True)
class Delivery:
    identity: str
    event: str
    fields: dict
    revision: str | None
    timestamp: float
    action: str | None
    association: str | None
    base_ref: str | None = None

    def expired(self, now: float) -> bool:
        return abs(now - self.timestamp) > 300


def _sender_association(body, author_object):
    # An editor or labeler can be different from the author.
    sender, author = body.get("sender"), author_object.get("user")
    if (isinstance(sender, dict) and isinstance(author, dict)
            and type(sender.get("id")) is int and type(author.get("id")) is int
            and sender["id"] == author["id"]):
        return author_object.get("author_association")
    return None


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def validate_fields(fields: dict) -> None:
    if not isinstance(fields, dict) or fields.keys() - FIELDS:
        raise ValueError("malformed")
    if "repository" in fields and not _matches(REPOSITORY, fields["repository"]):
        raise ValueError("malformed")
    if "ref" in fields:
        ref = fields["ref"]
        if (not _matches(r"[A-Za-z0-9_@#][A-Za-z0-9_@#./-]{0,254}", ref)
                or ref.endswith(("/", ".")) or any(part in ref for part in ("..", "//", "/."))):
            raise ValueError("malformed")
    if "number" in fields:
        number = fields["number"]
        if type(number) is not int or not 1 <= number <= 2147483647:
            raise ValueError("malformed")
    if "title" in fields:
        title = fields["title"]
        if not isinstance(title, str) or not 1 <= len(title) <= 200 or not title.strip():
            raise ValueError("malformed")
        # Unicode Bidi_Control, plus C0/C1 controls and invalid surrogates.
        if any(unicodedata.category(c) in {"Cc", "Cs"} or c in "\u061c\u200e\u200f"
               or "\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069" for c in title):
            raise ValueError("malformed")


def _github(body: dict, headers: Headers):
    # Unsigned headers may confirm a type but cannot choose between events.
    delivery, = headers.getlist("x-github-delivery")
    kind, = headers.getlist("x-github-event")
    markers = body.keys() & {"after", "pull_request", "check_run", "issue", "comment", "review", "review_thread"}
    repo = body["repository"]
    fields = {"repository": repo["full_name"]}
    revision = association = None
    if kind == "push" and markers == {"after"}:
        event, timestamp, revision = "push", repo["pushed_at"], body["after"]
        if body.get("deleted") or revision in ("0" * 40, "0" * 64):
            raise ValueError("malformed")
        fields["ref"] = body["ref"]
    elif kind == "pull_request" and markers - {"after"} == {"pull_request"}:
        # Synchronize events also have top-level before/after hashes.
        if "after" in markers and (body.get("action") != "synchronize"
                                   or body["after"] != body["pull_request"]["head"]["sha"]):
            raise ValueError("malformed")
        pr = body["pull_request"]
        event, timestamp, revision = "pull_request", pr["updated_at"], pr["head"]["sha"]
        fields.update({k: pr[k] for k in ("number", "title") if k in pr})
        if "ref" in pr["head"]:
            fields["ref"] = pr["head"]["ref"]
        association = _sender_association(body, pr)
    elif kind == "check_run" and markers == {"check_run"} and body["action"] == "completed":
        check = body["check_run"]
        event, timestamp, revision = "check_completed", check["completed_at"], check["head_sha"]
    elif ((kind == "issues" and markers == {"issue"})
          or (kind == "issue_comment" and markers == {"issue", "comment"})):
        issue = body["issue"]
        fields.update({k: issue[k] for k in ("number", "title") if k in issue})
        event = "issue" if kind == "issues" else "comment"
        timestamp = body[event]["updated_at"]
        association = _sender_association(body, body[event])
    else:
        raise ValueError("malformed")
    if event not in {"issue", "comment"} and revision is None:
        raise ValueError("malformed")
    if not (event == "push" and type(timestamp) is int):
        if not _matches(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", timestamp):
            raise ValueError("malformed")
        timestamp = datetime.fromisoformat(timestamp).timestamp()
    return delivery, event, fields, revision, timestamp, association


def parse(kind: str, raw: bytes, headers: Headers) -> Delivery:
    try:
        body = bounded_json(raw)
        if not isinstance(body, dict) or not raw.lstrip().startswith(b"{") or b"\0" in raw:
            raise ValueError("malformed")
        # Reject numeric overflow and lone surrogates even in unused members.
        json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
        if kind == "github":
            delivery, event, fields, revision, timestamp, association = _github(body, headers)
        elif kind == "generic":
            delivery, event, timestamp = body["delivery_id"], body["event"], body["timestamp"]
            if type(timestamp) is not int or ("source_revision" in body and body["source_revision"] is None):
                raise ValueError("malformed")
            association = body.get("sender_association")
            revision = body.get("source_revision")
            fields = {key: value for key, value in body.items() if key in FIELDS}
        else:
            raise ValueError("malformed")
        if (not _matches(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", delivery)
                or not _matches(ID["pattern"], event)
                or (revision is not None and not _matches(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", revision))):
            raise ValueError("malformed")
        if "repository" in fields:
            validate_fields({"repository": fields["repository"]})
        if not 0 <= timestamp < 253402300800:  # Unix epoch through year 9999
            raise ValueError("malformed")
        base_ref = None
        if kind == "github" and event == "pull_request":
            base = body["pull_request"].get("base")
            if isinstance(base, dict):
                base_ref = base.get("ref")
        return Delivery(delivery, event, fields, revision, timestamp, body.get("action"), association, base_ref)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        raise ValueError("malformed") from None
