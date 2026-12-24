"""Disposable localhost server for the interactive-session browser smoke."""
from pathlib import Path
from contextlib import ExitStack
from copy import deepcopy
import os
import ssl
import socket
import sys
import tempfile

from sqlalchemy import select
from fastapi.testclient import TestClient
import uvicorn
import yaml

from sovite.api import create_app
from sovite.castle_client import CastleOwnerPermitClient, CastleSupervisorClient
from sovite.castle_recipient import create_recipient_app
from sovite.direct_c0 import DirectC0Owner, DirectC0Profile
from sovite.keep_owner import KeepScopeOwner
from sovite.db import MetadataRow
from sovite.interactive_sessions import InteractiveSessionOwner, _prefix
from sovite.policy import load_bundle
from sovite.service import Platform
from sovite.settings import Settings
from sovite.worker import Worker
from test_interactive_sessions import SyntheticScopeOwner, SyntheticSupervisor
from test_castle_recipient import OWNER, RECIPIENT, OwnerTransport, RecipientTransport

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
    with tempfile.TemporaryDirectory(prefix="sovite-session-console-") as temp, socket.socket() as listener, ExitStack() as stack:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        directory = Path(temp)
        bundle, _ = load_bundle(ROOT / "config/platform.local.yaml")
        direct_mode = "--direct-c0" in sys.argv
        if direct_mode:
            grant = deepcopy(next(g for g in bundle["grants"] if g["id"] == "change-assessment"))
            grant.update(id="direct-c0", callers=[], input_class="C0", output_class="C0", caller_clearance="C0", receipt_class="C0", telemetry_class="C0", max_attempts=1, timeout_seconds=180)
            bundle["grants"].append(grant)
        path = directory / "bundle.yaml"
        path.write_text(yaml.safe_dump(bundle))
        settings = Settings(database_url=f"sqlite:///{directory / 'control.db'}", bundle_path=str(path),
                            artifact_path=str(directory / "artifacts"), operator_token=TOKEN,
                            public_origin=origin, secure_cookies=False, require_qualification=False,
                            embedded_worker=False, operator_recipes_scheduler_enabled=False,
                            installation_id="browser-c0" if direct_mode else "",
                            lease_seconds=30 if direct_mode else 300, job_timeout_seconds=180 if direct_mode else 300)
        platform = Platform(settings)
        platform.db.migrate()
        platform.initialize()
        if direct_mode:
            os.environ["SOVITE_CASTLE_OWNER_TOKEN"] = OWNER
            os.environ["SOVITE_CASTLE_RECIPIENT_TOKEN"] = RECIPIENT
            recipient_transport = RecipientTransport()
            owner_transport = OwnerTransport()
            verify = ssl.create_default_context()
            supervisor = CastleSupervisorClient("https://castle.test", RECIPIENT, verify=verify, transport=recipient_transport)
            keep = KeepScopeOwner(platform, owner_id="browser-keep", target_id="browser-target")
            owner = InteractiveSessionOwner(supervisor, keep)
            direct = DirectC0Owner(platform, owner, keep, DirectC0Profile("browser-c0", "browser-keep", "browser-target", "direct-c0", platform.active()[1], None))
            app = create_app(settings, platform, interactive_session_owner=owner, direct_c0_owner=direct)
            owner_transport.app = app
            permits = CastleOwnerPermitClient("https://owner.test", OWNER, verify=verify, transport=owner_transport)
            recipient_transport.client = stack.enter_context(TestClient(create_recipient_app(directory=directory / "recipient", recipient_token=RECIPIENT, owner=permits)))
        else:
            platform.submit("change-assessment", "synthetic private job input", "operator", "browser-job", is_operator=True, input_class="C2")
            assert Worker(platform).claim()
            scope = BrowserScope()
            owner = None if "--unavailable" in sys.argv else InteractiveSessionOwner(BrowserSupervisor(scope, platform), scope)
            app = create_app(settings, platform, interactive_session_owner=owner)
        try:
            config = uvicorn.Config(app, log_level="warning", access_log=False)
            print(f"ORIGIN={origin}", flush=True)
            uvicorn.Server(config).run(sockets=[listener])
        finally:
            platform.db.engine.dispose()


if __name__ == "__main__":
    main()
