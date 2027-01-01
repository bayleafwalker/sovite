"""Pin admission defaults independently of the signed payload parser."""
from dataclasses import replace

import pytest
from starlette.datastructures import Headers

from sovite import recipe_events
from sovite.event_payload import parse
from test_event_payload import DATE, ISSUE, REPO, REV, encoded, github

TRUSTED = {"OWNER", "MEMBER", "COLLABORATOR"}
ASSOCIATIONS = TRUSTED | {"CONTRIBUTOR", "FIRST_TIMER", "FIRST_TIME_CONTRIBUTOR", "MANNEQUIN", "NONE"}
DEFAULTS = {
    "pull_request": {"opened", "synchronize", "reopened"},
    "issue": {"opened"},
    "comment": {"created"},
    "check_completed": {"completed"},
}
ACTIONS = set.union(*DEFAULTS.values(), {"edited", "deleted", "closed", "labeled", "requested", "custom"})


def test_closed_default_lists():
    # An entirely new action or association must also require updating this contract.
    assert {event: set(values) for event, values in recipe_events._ACTIONS.items()} == DEFAULTS
    assert set(recipe_events._TRUSTED) == TRUSTED


def delivery(event, action, association="OWNER", sender=1):
    if event == "build.done":
        return parse("generic", encoded(action=action, sender_association=association), Headers())
    obj = {**ISSUE, "user": {"id": 1}, "author_association": association}
    payload = {"sender": {"id": sender}, "action": action}
    if event == "pull_request":
        pr = {**obj, "head": {"sha": REV, "ref": "topic"}, "base": {"ref": "main"}}
        return github("pull_request", {**payload, "pull_request": pr})
    if event == "issue":
        return github("issues", {**payload, "issue": obj})
    if event == "comment":
        return github("issue_comment", {**payload, "issue": ISSUE, "comment": obj})
    if event == "push":
        return github("push", {**payload, "ref": "refs/heads/main", "after": REV})
    assert event == "check_completed"
    return github("check_run", {**payload, "check_run": {"head_sha": REV, "completed_at": DATE}})


def matches(event, message, **selectors):
    rule = {"source": "site", "event": event, **selectors}
    kind = "generic" if event == "build.done" else "github"
    if kind == "github":
        rule["repository"] = REPO
    if event == "push":
        rule["refs"] = ["refs/heads/main"]
    recipe = {"event_binding": rule}
    return recipe_events._match({"operator_recipes": [recipe]}, "site", message, kind) is recipe


@pytest.mark.parametrize("event", ["pull_request", "issue", "comment", "build.done"])
@pytest.mark.parametrize("action", [None, "Opened", *sorted(ACTIONS)])
def test_action_selection(event, action):
    message = delivery(event, action)
    assert matches(event, message) == (event == "build.done" or action in DEFAULTS[event])
    assert not matches(event, message, actions=["another"])
    if action in ACTIONS:
        assert matches(event, message, actions=["another", action])


@pytest.mark.parametrize("event,action", [
    ("pull_request", "opened"), ("issue", "opened"), ("comment", "created"), ("build.done", "custom"),
])
@pytest.mark.parametrize("association", [None, "owner", *sorted(ASSOCIATIONS)])
def test_association_selection(event, action, association):
    message = delivery(event, action, association)
    assert matches(event, message) == (event != "comment" or association in TRUSTED)
    assert matches(event, message, sender_associations=["OWNER"]) == (association == "OWNER")
    if association in ASSOCIATIONS:
        assert matches(event, message, sender_associations=[association])
        if event != "build.done":
            other = delivery(event, action, association, sender=2)
            assert not matches(event, other, sender_associations=[association])


@pytest.mark.parametrize("event,action", [("push", None), ("check_completed", "completed")])
def test_no_association_evidence(event, action):
    message = delivery(event, action)
    assert matches(event, message)
    assert not matches(event, message, sender_associations=sorted(ASSOCIATIONS))
    assert not matches(event, message, actions=["requested"])
    if action:
        assert matches(event, message, actions=[action])


@pytest.mark.parametrize("action", [None, "created", "requested", "rerequested", "in_progress"])
def test_check_requires_completed_at_both_layers(action):
    with pytest.raises(ValueError, match="malformed"):
        delivery("check_completed", action)
    check = delivery("check_completed", "completed")
    assert not matches("check_completed", replace(check, action=action))
