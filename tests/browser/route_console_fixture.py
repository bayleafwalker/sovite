"""Disposable localhost server for the Routes/Recipes browser smoke."""
from pathlib import Path
import socket
import tempfile

import uvicorn
import yaml

from sovite.api import create_app
from sovite.policy import load_bundle
from sovite.service import Platform
from sovite.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
TOKEN = "synthetic-operator-route-smoke-000000"


def main():
    with tempfile.TemporaryDirectory(prefix="sovite-route-console-") as temp, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        bundle, _ = load_bundle(ROOT / "config/platform.local.yaml")
        bundle["operator_recipes"] = [{
            "id": "fixture-review", "name": "Synthetic update review",
            "grant_id": "change-assessment", "input_class": "C2",
            "target": {"id": "fixture", "enrollment_revision": "sha256:" + "b" * 64},
            "task": "Compare frozen synthetic data only.", "event_enabled": True,
        }]
        state = Path(temp)
        path = state / "bundle.yaml"
        path.write_text(yaml.safe_dump(bundle))
        settings = Settings(database_url=f"sqlite:///{state / 'control.db'}", bundle_path=str(path),
                            artifact_path=str(state / "artifacts"), operator_token=TOKEN,
                            public_origin=origin, secure_cookies=False, require_qualification=False,
                            deployment_binding="", embedded_worker=False,
                            operator_recipes_scheduler_enabled=False)
        platform = Platform(settings)
        platform.db.migrate()
        try:
            config = uvicorn.Config(create_app(settings, platform), log_level="warning", access_log=False)
            print(f"ORIGIN={origin}", flush=True)
            uvicorn.Server(config).run(sockets=[listener])
        finally:
            platform.db.engine.dispose()


if __name__ == "__main__":
    main()
