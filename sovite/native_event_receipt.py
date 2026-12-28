"""Bounded observation of the pinned Codex exec JSONL protocol.

This is not an execution policy, command classifier, or complete effect witness.
The exact upstream processor can omit some underlying notifications. A receipt
counts observed events only; external isolation and task-specific acceptance
remain separate requirements.
"""
from __future__ import annotations

import json
from collections import Counter

# Match the optional native image's Dockerfile pin. Review the upstream
# exec_events.rs and event_processor_with_jsonl_output.rs at rust-v0.163.0
# before changing this, rather than accepting arbitrary CLI versions.
CLI_VERSION = "codex-cli 0.163.0"
MAX_BYTES = 4 * 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024
MAX_EVENTS = 8192


class NativeEventProtocolError(ValueError):
    """Fixed diagnostic only: never include event text or an opaque ID."""


def require(condition: bool) -> None:
    if not condition:
        raise NativeEventProtocolError("native_event_protocol_error")


def unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def invalid_constant(_: str) -> None:
    require(False)


def shape(value: object, keys: set[str]) -> bool:
    return isinstance(value, dict) and set(value) == keys


def integer(value: object) -> bool:
    return type(value) is int


def parse_receipt(raw: bytes, answer: str) -> dict:
    """Validate one fresh, completed turn and return only closed counters.

    The event payload is transient private memory, not retained telemetry.
    Commands are compared only within a matched lifecycle, not interpreted or
    authorized by this function. Unknown item types and unobservable or
    contradictory transitions cannot be represented as successful receipts.
    """
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES and raw.endswith(b"\n"))
    lines = raw[:-1].split(b"\n")
    require(3 <= len(lines) <= MAX_EVENTS)
    counts = Counter({key: 0 for key in (
        "agent_messages", "reasoning_items", "todo_lists", "command_completed",
        "command_failed", "command_declined")})
    active: dict[str, tuple[str, str | None]] = {}
    seen: set[str] = set()
    last_message = None
    phase = "new"
    try:
        for line in lines:
            require(0 < len(line) <= MAX_LINE_BYTES)
            event = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object,
                               parse_constant=invalid_constant)
            require(isinstance(event, dict) and isinstance(event.get("type"), str))
            kind = event["type"]
            if phase == "new":
                require(kind == "thread.started" and shape(event, {"type", "thread_id"})
                        and isinstance(event["thread_id"], str) and bool(event["thread_id"]))
                phase = "thread"
                continue
            if phase == "thread":
                require(kind == "turn.started" and shape(event, {"type"}))
                phase = "turn"
                continue
            require(phase == "turn")
            if kind == "turn.completed":
                usage_required = {"input_tokens", "cached_input_tokens", "cache_write_input_tokens",
                                  "output_tokens", "reasoning_output_tokens"}
                require(shape(event, {"type", "usage"}) and isinstance(event["usage"], dict))
                usage = event["usage"]
                require(set(usage) == usage_required
                        and all(integer(v) and 0 <= v < 2**63 for v in usage.values()))
                require(not active and isinstance(last_message, str) and bool(last_message.strip())
                        and last_message == answer)
                phase = "complete"
                continue
            require(kind in {"item.started", "item.updated", "item.completed"}
                    and shape(event, {"type", "item"}))
            item = event["item"]
            require(isinstance(item, dict) and isinstance(item.get("id"), str)
                    and bool(item["id"]) and isinstance(item.get("type"), str))
            item_id, item_kind = item["id"], item["type"]
            if item_kind in {"agent_message", "reasoning"}:
                require(kind == "item.completed" and item_id not in seen
                        and shape(item, {"id", "type", "text"}) and isinstance(item["text"], str))
                seen.add(item_id)
                if item_kind == "agent_message":
                    last_message = item["text"]
                    counts["agent_messages"] += 1
                else:
                    counts["reasoning_items"] += 1
                continue
            if item_kind == "todo_list":
                require(shape(item, {"id", "type", "items"}) and isinstance(item["items"], list)
                        and all(shape(step, {"text", "completed"}) and isinstance(step["text"], str)
                                and type(step["completed"]) is bool for step in item["items"]))
                signature = (item_kind, None)
            elif item_kind == "command_execution":
                require(shape(item, {"id", "type", "command", "aggregated_output", "exit_code", "status"})
                        and isinstance(item["command"], str) and bool(item["command"])
                        and isinstance(item["aggregated_output"], str)
                        and isinstance(item["status"], str))
                exit_code = item["exit_code"]
                status = item["status"]
                require(exit_code is None or integer(exit_code) and -(2**31) <= exit_code < 2**31)
                if kind == "item.started":
                    require(status == "in_progress" and exit_code is None)
                else:
                    require(kind == "item.completed" and (
                        status == "completed" and exit_code == 0 or
                        status == "failed" and exit_code != 0 or
                        status == "declined" and exit_code is None))
                signature = (item_kind, item["command"])
            else:
                # File effects, MCP, collab, web, errors and new types are not
                # part of this observed native review receipt profile.
                require(False)
            if kind == "item.started":
                require(item_id not in seen)
                seen.add(item_id)
                active[item_id] = signature
            else:
                require(active.get(item_id) == signature)
                if kind == "item.completed":
                    del active[item_id]
                    counts["todo_lists" if item_kind == "todo_list" else f"command_{status}"] += 1
                else:
                    require(item_kind == "todo_list")
        require(phase == "complete")
    except (ValueError, UnicodeError, RecursionError, TypeError, KeyError):
        # JSON parser exceptions may contain raw payload snippets; suppress them.
        raise NativeEventProtocolError("native_event_protocol_error") from None
    return {"receipt_version": 1, "cli_version": CLI_VERSION,
            "turn_completed": True, "answer_matches_event": True,
            "event_count": len(lines), **counts}
