"""Offline review of operator-owned desired state, not an execution authority."""

from __future__ import annotations

from .hosting import compile_bundle
from .policy import DEFINITIONS, bundle_generation

SECTIONS = (*DEFINITIONS, "connector_roles", "output_contracts")


def same_except_order(before: dict, after: dict) -> bool:
    """Whether two compiled bundles differ at most in the order of listed resources.

    Order may carry meaning, so this never makes two generations equivalent. It
    identifies a change that names no changed resource and must be deliberate.
    """
    def ordered(bundle):
        return bundle_generation({key: sorted(value, key=lambda row: row["id"]) if key in SECTIONS else value
                                  for key, value in bundle.items()})
    return ordered(before) == ordered(after)


def plan_bundle(baseline: dict, desired: dict, *, baseline_envelope=None,
                desired_envelope=None) -> dict:
    """Compare validated declarations without reading jobs, credentials or state.

    The baseline is supplied by the operator; it is not an observation of the
    currently active deployment. No resource values or instructions are emitted.
    """
    before, before_generation = compile_bundle(baseline, baseline_envelope)
    after, after_generation = compile_bundle(desired, desired_envelope)
    changes = []
    reordered = []
    for section in SECTIONS:
        old_rows, new_rows = before.get(section, []), after.get(section, [])
        old = {row["id"]: row for row in old_rows}
        new = {row["id"]: row for row in new_rows}
        for key in sorted(old.keys() | new.keys()):
            if key not in old:
                action = "add"
            elif key not in new:
                action = "remove"
            elif old[key] != new[key]:
                action = "change"
            else:
                continue
            changes.append({"section": section, "id": key, "action": action})
        if [key for key in old if key in new] != [key for key in new if key in old]:
            reordered.append(section)
    fields = sorted(field for field in before.keys() | after.keys()
                    if field not in SECTIONS and before.get(field) != after.get(field))
    # Presence/absence of an empty optional section may be generation-changing.
    fields.extend(sorted(field for field in SECTIONS
                         if (field in before) != (field in after)))
    changed = before_generation != after_generation
    return {
        "schema": "sovite.provisioning-plan/v1",
        "baseline_generation": before_generation,
        "desired_generation": after_generation,
        "generation_changed": changed,
        "baseline_kind": "operator-supplied-declaration",
        "resource_changes": changes,
        "reordered_sections": reordered,
        "reorder_only": changed and baseline_envelope == desired_envelope and same_except_order(before, after),
        "changed_bundle_fields": fields,
        "hosting_envelope_changed": baseline_envelope != desired_envelope,
        "activation_effect": {
            "supersedes_other_generations": changed,
            "blocks_old_queued_work": changed,
            "requests_old_running_work_cancellation": changed,
            "requires_current_qualification_check": True,
        },
        "assertions": {
            "deployment_observed": False,
            "dispatch_authorized": False,
            "work_state_reconciled": False,
            "result_accepted": False,
        },
    }
