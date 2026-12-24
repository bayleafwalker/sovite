"""Disposable localhost server for the interactive-session browser smoke."""
from pathlib import Path
import socket
import sys
import tempfile

from sqlalchemy import select
import uvicorn
import yaml

from sovite.api import create_app
from sovite.db import MetadataRow
from sovite.interactive_sessions import InteractiveSessionOwner, _prefix
from sovite.policy import load_bundle
from sovite.service import Platform
from sovite.settings import Settings
from sovite.worker import Worker
from test_interactive_sessions import SyntheticScopeOwner, SyntheticSupervisor

ROOT = Path(__file__).resolve().parents[2]
TOKEN = "synthetic-operator-session-browser-000000"


class BrowserScope(SyntheticScopeOwner):
    def receipt(self, *, session, scope, receipt_id):
        if receipt_id == "input-a" and receipt_id not in self.receipts:
            record = session.scalar(select(MetadataRow).where(MetadataRow.key.startswith(_prefix("operator"), autoescape=True))).value
            self.prepare({**record, "session_id": record["id"]}, receipt_id=receipt_id, kind="turn-input",
                         attempt_id=record["attempt_id"], operation_id=None, data_class=record["binding"]["input_class"])
        return super().receipt(session=session, scope=scope, receipt_id=receipt_id)


class BrowserSupervisor(SyntheticSupervisor):
    def transition(self, *, operation, authorization_check, runtime_authorization_check):
        # Lose the first applied attach acknowledgement. Reconciliation must
        # observe the original operation, never create another runtime effect.
        self.lose_reply = operation["operation"] == "attach" and not self.calls
        try:
            return super().transition(operation=operation, authorization_check=authorization_check,
                                      runtime_authorization_check=runtime_authorization_check)
        finally:
            self.lose_reply = False


def main():
    with tempfile.TemporaryDirectory(prefix="sovite-session-console-") as temp, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        directory = Path(temp)
        bundle, _ = load_bundle(ROOT / "config/platform.local.yaml")
        path = directory / "bundle.yaml"
        path.write_text(yaml.safe_dump(bundle))
        settings = Settings(database_url=f"sqlite:///{directory / 'control.db'}", bundle_path=str(path),
                            artifact_path=str(directory / "artifacts"), operator_token=TOKEN,
                            public_origin=origin, secure_cookies=False, require_qualification=False,
                            embedded_worker=False, operator_recipes_scheduler_enabled=False,
                            lease_seconds=300, job_timeout_seconds=300)
        platform = Platform(settings)
        platform.db.migrate()
        platform.initialize()
        platform.submit("change-assessment", "synthetic private job input", "operator", "browser-job", is_operator=True, input_class="C2")
        assert Worker(platform).claim()
        scope = BrowserScope()
        owner = None if "--unavailable" in sys.argv else InteractiveSessionOwner(BrowserSupervisor(scope, platform), scope)
        try:
            config = uvicorn.Config(create_app(settings, platform, interactive_session_owner=owner), log_level="warning", access_log=False)
            print(f"ORIGIN={origin}", flush=True)
            uvicorn.Server(config).run(sockets=[listener])
        finally:
            platform.db.engine.dispose()


if __name__ == "__main__":
    main()
