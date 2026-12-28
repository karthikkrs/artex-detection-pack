import pytest


@pytest.fixture(autouse=True)
def isolated_log_store(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "investigations.sqlite"))
