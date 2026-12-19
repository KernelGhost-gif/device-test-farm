from __future__ import annotations

import threading
from pathlib import Path

import pytest

from dtf.controller import ControllerConfig, make_server
from dtf.security import random_secret
from dtf.store import Store


@pytest.fixture
def running_controller(tmp_path: Path):
    admin, enroll, signing = random_secret(), random_secret(), random_secret()
    store = Store(str(tmp_path / "dtf.sqlite3"), str(tmp_path / "artifacts"), lease_seconds=5)
    config = ControllerConfig(store, admin, enroll, signing)
    server = make_server("127.0.0.1", 0, config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {"url": f"http://127.0.0.1:{server.server_address[1]}", "admin": admin,
               "enroll": enroll, "signing": signing, "store": store}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
