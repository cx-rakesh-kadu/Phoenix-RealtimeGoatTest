import pytest

import sql_injection


@pytest.fixture
def client():
    sql_injection.init_db()
    sql_injection.app.config['TESTING'] = True
    with sql_injection.app.test_client() as test_client:
        yield test_client


def test_hsts_header_on_success_response(client):
    response = client.get('/secure/user?id=1')
    assert response.status_code == 200
    hsts = response.headers.get('Strict-Transport-Security')
    assert hsts is not None
    assert 'max-age=31536000' in hsts
    assert 'includeSubDomains' in hsts


def test_hsts_header_on_search_response(client):
    response = client.get('/secure/search?q=admin')
    assert response.headers.get('Strict-Transport-Security') is not None


def test_hsts_header_on_not_found_response(client):
    response = client.get('/does-not-exist')
    assert response.status_code == 404
    assert response.headers.get('Strict-Transport-Security') is not None
