import importlib.util
import pathlib

import pytest

MODULE_PATH = pathlib.Path(__file__).with_name("secrets.py")


def load_module():
    # Load by path: the module name "secrets" would otherwise clash with the stdlib.
    spec = importlib.util.spec_from_file_location("repo_secrets", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_client_secret_not_hardcoded_in_source():
    assert "my-client-secret-SECRET" not in MODULE_PATH.read_text()


def test_client_secret_loaded_from_environment(monkeypatch):
    monkeypatch.setenv("CLIENT_SECRET", "env-provided-value")
    module = load_module()
    result = module.get_secrets_dict()
    assert result["client_secret"] == "env-provided-value"
    assert result["client_id"] == "my-client-id"


def test_client_secret_none_when_unset(monkeypatch):
    monkeypatch.delenv("CLIENT_SECRET", raising=False)
    module = load_module()
    assert module.get_secrets_dict()["client_secret"] is None
