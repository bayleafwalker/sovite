"""An isolated native harness must refuse inherited control authority before effects."""
import pytest

from sovite import harness_api


@pytest.mark.parametrize('name', [
    'SOVITE_DATABASE_URL', 'SOVITE_DATABASE_SCHEMA', 'SOVITE_DATABASE_MIGRATE',
    'SOVITE_ARTIFACT_PATH', 'SOVITE_S3_ENDPOINT', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
    'SOVITE_OPERATOR_TOKEN', 'SOVITE_AUTHOR_TOKEN', 'SOVITE_ACTIVATOR_TOKEN',
    'SOVITE_AUTHORITY_TOKEN', 'SOVITE_CALLER_TOKENS', 'SOVITE_EXECUTION_TOKENS',
    'SOVITE_EXECUTION_TOKEN',
    'SOVITE_ARTIFACT_BACKEND', 'SOVITE_S3_BUCKET', 'SOVITE_S3_REGION',
    'AWS_PROFILE', 'AWS_SHARED_CREDENTIALS_FILE', 'AWS_WEB_IDENTITY_TOKEN_FILE',
    'AWS_CONTAINER_CREDENTIALS_FULL_URI', 'SOVITE_QUALIFICATION_PRIVATE_KEY',
])
def test_inherited_control_authority_refuses_before_configuration_or_state(monkeypatch, name):
    canary = 'synthetic-control-authority-must-never-be-disclosed'
    monkeypatch.setenv(name, canary)
    effects = []
    def configuration(*args, **kwargs):
        effects.append('configuration-loaded')
        raise AssertionError('configuration loaded before credential boundary')
    monkeypatch.setattr(harness_api, 'load_bundle', configuration)
    with pytest.raises(ValueError, match='isolated environment') as caught:
        harness_api.create_app()
    assert effects == []
    assert canary not in str(caught.value)


def test_own_token_provider_and_hosting_settings_reach_normal_configuration(monkeypatch):
    monkeypatch.setenv('SOVITE_HARNESS_TOKEN', 'synthetic-dedicated-harness-token')
    monkeypatch.setenv('OPENAI_API_KEY', 'synthetic-provider-token')
    monkeypatch.setenv('SOVITE_HOSTING_ENVELOPE', '/synthetic/envelope.json')
    monkeypatch.setenv('SOVITE_QUALIFICATION_PUBLIC_KEYS', '["/synthetic/public.pem"]')
    class ConfigurationReached(Exception):
        pass
    def configuration(*args, **kwargs):
        raise ConfigurationReached()
    monkeypatch.setattr(harness_api, 'load_bundle', configuration)
    with pytest.raises(ConfigurationReached):
        harness_api.create_app()


def test_native_task_environment_does_not_inherit_owner_permit_token(monkeypatch, tmp_path):
    from sovite.adapters import AdapterRunner

    canary = 'synthetic-owner-permit-token-never-for-child'
    monkeypatch.setenv('SOVITE_NATIVE_PERMIT_TOKEN', canary)
    env = AdapterRunner.native_environment(tmp_path / 'work', tmp_path / 'home')
    assert canary not in env.values()
    assert 'SOVITE_NATIVE_PERMIT_TOKEN' not in env
    assert 'SOVITE_NATIVE_PERMIT_CA' not in env


@pytest.mark.parametrize("variant", ["disabled", "missing", "ambiguous"])
def test_native_binding_requires_unique_enabled_grant_before_state(monkeypatch, tmp_path, variant):
    """The synthetic configured binding is denied before any durable effect."""
    import copy
    from pathlib import Path
    import yaml

    root = Path(__file__).resolve().parents[1]
    bundle = yaml.safe_load((root / "config/platform.ollama.yaml").read_text())
    native = next(grant for grant in bundle["grants"] if grant["agent"] == "code-review")
    if variant == "disabled":
        native["enabled"] = False
    elif variant == "missing":
        bundle["grants"].remove(native)
    else:
        duplicate = copy.deepcopy(native)
        duplicate["id"] = "ambiguous-native-grant"
        bundle["grants"].append(duplicate)
    bundle_path = tmp_path / "bundle.yaml"
    bundle_path.write_text(yaml.safe_dump(bundle))
    state_path = tmp_path / "native-state"
    monkeypatch.setenv("SOVITE_BUNDLE_PATH", str(bundle_path))
    monkeypatch.setenv("SOVITE_HARNESS_AGENT_ID", "code-review")
    monkeypatch.setenv("SOVITE_HARNESS_TOKEN", "synthetic-dedicated-harness-token")
    monkeypatch.setenv("SOVITE_HARNESS_STATE_PATH", str(state_path))
    with pytest.raises(ValueError, match="requires exactly one enabled grant"):
        harness_api.create_app()
    assert not state_path.exists()


def test_unique_enabled_native_binding_is_admitted_to_state_initialization(monkeypatch, tmp_path):
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    monkeypatch.setenv("SOVITE_BUNDLE_PATH", str(root / "config/platform.ollama.yaml"))
    monkeypatch.setenv("SOVITE_HARNESS_AGENT_ID", "code-review")
    monkeypatch.setenv("SOVITE_HARNESS_TOKEN", "synthetic-dedicated-harness-token")
    state_path = tmp_path / "native-state"
    monkeypatch.setenv("SOVITE_HARNESS_STATE_PATH", str(state_path))
    app = harness_api.create_app()
    assert app is not None
    assert (state_path / "tasks.sqlite3").is_file()
