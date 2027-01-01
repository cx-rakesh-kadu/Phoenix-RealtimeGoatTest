import sqlite3

import pytest

pytest.importorskip("flask")
pytest.importorskip("psycopg2")

import sql_injection  # noqa: E402


@pytest.fixture
def client():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT, email TEXT)")
    rows = [(i, f"user{i}", f"user{i}@example.com") for i in range(sql_injection.MAX_SEARCH_RESULTS + 50)]
    conn.executemany("INSERT INTO users VALUES (?, ?, ?)", rows)
    conn.commit()
    sql_injection.db_connection = conn
    sql_injection.app.config["TESTING"] = True
    with sql_injection.app.test_client() as c:
        yield c
    conn.close()


def test_search_results_are_capped(client):
    resp = client.get("/vulnerable/search", query_string={"q": "user"})
    assert resp.status_code == 200
    lines = resp.get_data(as_text=True).splitlines()
    assert len(lines) == sql_injection.MAX_SEARCH_RESULTS


def test_search_small_result_set_unchanged(client):
    resp = client.get("/vulnerable/search", query_string={"q": "user100"})
    assert resp.status_code == 200
    lines = resp.get_data(as_text=True).splitlines()
    assert lines == ["User: ID=100, Username=user100, Email=user100@example.com"]
