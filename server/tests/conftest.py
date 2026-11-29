import os
import tempfile

import pytest

_session_db = os.path.join(tempfile.mkdtemp(prefix="scan-tests-"), "scans.sqlite3")
os.environ["SCAN_DB_PATH"] = _session_db

import db  # noqa: E402


@pytest.fixture(autouse=True)
def installed_models(monkeypatch):
    """Pretend Ollama has the default model installed, without calling it.

    Tests that need a different answer set app._installed_models themselves.
    """
    import app  # imported lazily: it initialises the database on import

    models = [app.OLLAMA_MODEL]
    monkeypatch.setattr(app, "_installed_models", lambda: models)
    return models


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    path = str(tmp_path / "scans.sqlite3")
    monkeypatch.setattr(db, "DB_PATH", path)
    db.init_db(path)
    return path
