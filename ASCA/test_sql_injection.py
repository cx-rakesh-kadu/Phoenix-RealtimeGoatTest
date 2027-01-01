import importlib.util
import pathlib

import pytest

MODULE_PATH = pathlib.Path(__file__).with_name("sql_injection.py")


def load_module():
    # Load by path so the test does not depend on the package layout.
    spec = importlib.util.spec_from_file_location("repo_sql_injection", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def client():
    module = load_module()
    module.init_db()
    module.app.config["TESTING"] = True
    return module.app.test_client()


def test_secure_search_returns_matching_user(client):
    resp = client.get("/secure/search", query_string={"q": "admin"})
    assert resp.status_code == 200
    assert "Username=admin" in resp.get_data(as_text=True)


def test_secure_search_empty_term_still_allowed(client):
    resp = client.get("/secure/search")
    assert resp.status_code == 200


@pytest.mark.parametrize(
    "payload",
    [
        "admin'--",
        "' OR '1'='1",
        "%",
        "_dm_n%",
        "admin; DROP TABLE users",
        "a b",
    ],
)
def test_secure_search_rejects_unexpected_characters(client, payload):
    resp = client.get("/secure/search", query_string={"q": payload})
    assert resp.status_code == 400


def test_secure_search_rejects_oversized_term(client):
    module = load_module()
    too_long = "a" * (module.MAX_SEARCH_TERM_LENGTH + 1)
    resp = client.get("/secure/search", query_string={"q": too_long})
    assert resp.status_code == 400
