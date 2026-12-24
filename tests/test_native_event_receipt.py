import asyncio
import json
import logging
from pathlib import Path

import pytest

from sovite.adapters import AdapterRunner, RuntimeFailure
from sovite.native_event_receipt import CLI_VERSION, MAX_BYTES, NativeEventProtocolError, parse_receipt

ANSWER = "Synthetic arithmetic mismatch: expected 6, observed 7."
USAGE = {"input_tokens": 1, "cached_input_tokens": 0, "output_tokens": 1,
         "reasoning_output_tokens": 0, "cache_write_input_tokens": 0}
START = [{"type": "thread.started", "thread_id": "private-thread"}, {"type": "turn.started"}]
END = [{"type": "item.completed", "item": {"id": "private-message", "type": "agent_message", "text": ANSWER}},
       {"type": "turn.completed", "usage": USAGE}]


def events(*items):
    return b"".join(json.dumps(e).encode() + b"\n" for e in (*START, *items, *END))


def command_event(event, *, status="in_progress", code=None, command="cat demo.py", output=""):
    # Merely a synthetic typed event fixture; nothing spawns this command.
    return {"type": event, "item": {"id": "private-action", "type": "command_execution", "command": command,
        "aggregated_output": output, "exit_code": code, "status": status}}


@pytest.mark.parametrize("items,count", [([], 0), ([command_event("item.started"),
    command_event("item.completed", status="completed", code=0, output="synthetic-private-output")], 1)])
def test_observed_receipt(items, count):
    result = parse_receipt(events(*items), ANSWER)
    assert result == {"receipt_version": 1, "cli_version": CLI_VERSION, "turn_completed": True,
        "answer_matches_event": True, "event_count": 4 + len(items), "agent_messages": 1,
        "reasoning_items": 0, "todo_lists": 0, "command_completed": count,
        "command_failed": 0, "command_declined": 0}
    assert all(s not in json.dumps(result) for s in ("private", ANSWER, "cat demo.py"))


@pytest.mark.parametrize("status,code", [("failed", 1), ("failed", None), ("declined", None)])
def test_terminal_non_success_count(status, code):
    result = parse_receipt(events(command_event("item.started"),
        command_event("item.completed", status=status, code=code)), ANSWER)
    assert result[f"command_{status}"] == 1
    assert result["command_completed"] == 0


def test_todo_and_reasoning_lifecycles():
    def todo(event, completed):
        return {"type": event, "item": {"type": "todo_list", "id": "private-todo",
            "items": [{"text": "private-reasoning-step", "completed": completed}]}}
    reasoning = {"type": "item.completed", "item": {"type": "reasoning", "id": "private-reasoning",
        "text": "private-summary"}}
    raw = events(todo("item.started", False), todo("item.updated", True), reasoning,
                 todo("item.completed", True))
    receipt = parse_receipt(raw, ANSWER)
    assert receipt["todo_lists"] == receipt["reasoning_items"] == 1
    assert receipt["command_completed"] == 0
    assert "private" not in json.dumps(receipt)
    with pytest.raises(NativeEventProtocolError):
        parse_receipt(events(todo("item.updated", True)), ANSWER)


@pytest.mark.parametrize("raw,answer", [
    (b"x" * (MAX_BYTES + 1), ANSWER), (b"{\n", ANSWER),
    (events()[:-1], ANSWER), (events().rsplit(b"\n", 2)[0] + b"\n", ANSWER),
    (events(), "invented result"), (events() + b'{"type":"turn.started"}\n', ANSWER),
    (events(command_event("item.started")), ANSWER),
    (events(command_event("item.completed", status="completed", code=0)), ANSWER),
    (events(command_event("item.started"), command_event("item.started")), ANSWER),
    (events(command_event("item.started"), command_event("item.completed", status="completed", code=1)), ANSWER),
    (events(command_event("item.started"), command_event("item.completed", status="completed", code=False)), ANSWER),
    (events(command_event("item.started"), command_event("item.completed", status="completed", code=0, command="other")), ANSWER),
    (events({"type": "item.completed", "item": {"id": "untrusted", "type": "future_action"}}), ANSWER),
    (events({"type": "item.completed", "item": {"id": "untrusted", "type": "file_change"}}), ANSWER),
    (events().replace(b'"type": "turn.started"', b'"type":"turn.started","type":"turn.started"'), ANSWER),
    (events().replace(b'"input_tokens": 1', b'"input_tokens": NaN'), ANSWER),
    (events().replace(b'"input_tokens": 1', b'"input_tokens": true'), ANSWER),
    (events().replace(b'"input_tokens": 1', b'"input_tokens": 9223372036854775808'), ANSWER),
    (events().replace(b', "cache_write_input_tokens": 0', b''), ANSWER),
    (events().replace(b'"cache_write_input_tokens": 0', b'"cache_write_input_tokens": -1'), ANSWER),
    (events().replace(b'"thread_id": "private-thread"', b'"thread_id": "\xff"'), ANSWER),
    (events({"type": "error", "message": "untrusted-private-data"}), ANSWER),
])
def test_invalid_or_incomplete_receipts_fail_closed(raw, answer):
    with pytest.raises(NativeEventProtocolError, match="^native_event_protocol_error$"):
        parse_receipt(raw, answer)


@pytest.fixture
def recipe(monkeypatch):
    monkeypatch.delenv("SOVITE_NATIVE_WORKSPACE", raising=False)
    monkeypatch.delenv("SOVITE_NATIVE_HOME_ROOT", raising=False)
    monkeypatch.setenv("SYNTHETIC_PROVIDER_KEY", "private-key-fixture")
    return {"harness": {}, "model": {"adapter": "openai-compatible", "wire_api": "responses",
        "api_key_env": "SYNTHETIC_PROVIDER_KEY", "endpoint": "https://provider.invalid/v1", "id": "m", "model": "m"},
        "agent": {"id": "a"}, "generation": "private-generation", "mode": "development"}


def catalog(slug="m"):
    return {"slug": slug, "display_name": "Synthetic model", "instructions_template": "Synthetic fixture.",
        "shell_type": "unified_exec", "visibility": "hide", "supported_in_api": True,
        "supported_reasoning_levels": [{"effort": "none", "description": "No reasoning."}],
        "support_verbosity": False, "default_verbosity": None, "apply_patch_tool_type": None,
        "truncation_policy": {"mode": "bytes", "limit": 10000},
        "supports_reasoning_summary_parameter": True, "input_modalities": ["text"]}


def test_qwen_local_catalog_is_exact_and_does_not_invent_capacity(tmp_path):
    from sovite.adapters import native_codex_catalog
    model = {"model": "qwen3:4b", "native_codex_catalog": catalog("qwen3:4b")}
    path = native_codex_catalog(model, tmp_path)
    value = json.loads(path.read_text())
    assert value["models"][0]["slug"] == "qwen3:4b"
    assert "context_window" not in value["models"][0]
    assert "max_context_window" not in value["models"][0]
    assert value["models"][0]["supported_reasoning_levels"] == catalog("qwen3:4b")["supported_reasoning_levels"]


def test_qwen_metadata_mismatch_refuses_before_native_launch(monkeypatch, recipe):
    recipe["model"]["model"] = "qwen3:4b"
    recipe["model"]["native_codex_catalog"] = catalog("qwen3:8b")
    calls = []
    runner = AdapterRunner()
    async def identity(*args, **kwargs):
        return {}
    async def process(command, **kwargs):
        calls.append(command)
        return CLI_VERSION.encode() + b"\n"
    monkeypatch.setattr(runner, "verify_model_identity", identity)
    monkeypatch.setattr(runner, "native_process", process)
    with pytest.raises(RuntimeFailure, match="native_runtime_unavailable"):
        asyncio.run(runner.native_codex(recipe, "synthetic", "job"))
    assert calls == []


@pytest.mark.parametrize("failure", [None, "version", "protocol", "cancel", "capture", "missing_result"])
def test_adapter_retains_only_aggregate_and_unchanged_result(monkeypatch, caplog, recipe, failure):
    recipe["model"]["native_codex_catalog"] = catalog()
    recipe["model"]["parameters"] = {"reasoning_effort": "none"}
    calls = []
    runner = AdapterRunner()
    async def identity(*args, **kwargs):
        return {}
    monkeypatch.setattr(runner, "verify_model_identity", identity)
    async def process(command, *, cwd, env, prompt):
        calls.append(command)
        if command == ["codex", "--version"]:
            assert "SYNTHETIC_PROVIDER_KEY" not in env and not prompt
            return b"codex-cli 0.0.0\n" if failure == "version" else CLI_VERSION.encode() + b"\n"
        assert command[:3] == ["codex", "exec", "--json"]
        catalog_path = Path(env["HOME"]) / "native-model-catalog.json"
        catalog_arg = "model_catalog_json=" + json.dumps(str(catalog_path))
        assert command.count(catalog_arg) == 1
        installed_catalog = json.loads(catalog_path.read_text())
        assert installed_catalog["models"][0]["slug"] == recipe["model"]["model"]
        assert installed_catalog["models"][0]["supported_reasoning_levels"] == catalog()["supported_reasoning_levels"]
        assert "model_supports_reasoning_summaries" not in command
        assert "model_reasoning_effort=\"none\"" in command
        assert env["SYNTHETIC_PROVIDER_KEY"] == "private-key-fixture"
        assert prompt.endswith("private-task-fixture")
        if failure == "cancel":
            raise asyncio.CancelledError
        if failure == "capture":
            raise RuntimeFailure("native_result_too_large")
        if failure != "missing_result":
            Path(command[command.index("--output-last-message") + 1]).write_text(ANSWER)
        return b"not-json\n" if failure == "protocol" else events()
    monkeypatch.setattr(runner, "native_process", process)
    with caplog.at_level(logging.INFO, logger="uvicorn.error.sovite.native_event_receipt"):
        if failure:
            expected = "native_event_version_mismatch" if failure == "version" else "external_execution_uncertain"
            with pytest.raises(RuntimeFailure, match=expected):
                asyncio.run(runner.native_codex(recipe, "private-task-fixture", "private-job"))
        else:
            result = asyncio.run(runner.native_codex(recipe, "private-task-fixture", "private-job"))
            assert set(result) == {"kind", "answer", "agent_id", "model_id", "generation", "isolation"}
            assert result["answer"] == ANSWER
    assert len(calls) == (1 if failure == "version" else 2)
    if failure:
        assert "native_event_receipt " not in caplog.text
    else:
        receipt_lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("native_event_receipt ")]
        assert len(receipt_lines) == 1
        receipt = json.loads(receipt_lines[0].removeprefix("native_event_receipt "))
        assert receipt["turn_completed"] is True and receipt["command_completed"] == 0
        assert len(receipt["configuration_digest"]) == 64
        assert all(value not in caplog.text for value in ("private-", ANSWER))


def test_missing_or_mismatched_metadata_refuses_before_native_launch(monkeypatch, recipe):
    calls = []
    runner = AdapterRunner()
    async def identity(*args, **kwargs):
        return {}
    async def process(command, **kwargs):
        calls.append(command)
        return CLI_VERSION.encode() + b"\n"
    monkeypatch.setattr(runner, "verify_model_identity", identity)
    monkeypatch.setattr(runner, "native_process", process)
    with pytest.raises(RuntimeFailure, match="native_runtime_unavailable"):
        asyncio.run(runner.native_codex(recipe, "synthetic", "job"))
    assert calls == []
