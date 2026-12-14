"""Gateway: rate limiting and uniform errors."""

from datetime import timedelta

from fastapi.testclient import TestClient

from tests.helpers import API, make_app


def _client(**overrides):
    app = make_app(enable_rate_limit=True, **overrides)
    return app, TestClient(app)


def test_requests_over_the_limit_get_429(monkeypatch):
    app, client = _client(rate_limit_per_minute=5)
    codes = [client.get(f"{API}/me/events").status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]
    assert client.get(f"{API}/me/events").json() == {"error": "rate_limited"}


def test_the_window_slides_so_traffic_resumes(monkeypatch):
    app, client = _client(rate_limit_per_minute=3)
    for _ in range(3):
        client.get(f"{API}/me/events")
    assert client.get(f"{API}/me/events").status_code == 429
    app.state.services.clock.advance(timedelta(seconds=61))
    assert client.get(f"{API}/me/events").status_code == 401


def test_authentication_routes_have_a_stricter_limit():
    app, client = _client(rate_limit_per_minute=100, auth_rate_limit_per_minute=3)
    codes = [
        client.post(f"{API}/auth/challenge", json={"purpose": "session"}).status_code
        for _ in range(5)
    ]
    assert codes == [200, 200, 200, 429, 429]
    assert client.get(f"{API}/me/events").status_code == 401  # general traffic unaffected


def test_limits_are_per_client():
    app, client = _client(rate_limit_per_minute=2)
    for _ in range(2):
        client.get(f"{API}/me/events")
    assert client.get(f"{API}/me/events").status_code == 429
    other = TestClient(app, client=("203.0.113.7", 50000))
    assert other.get(f"{API}/me/events").status_code == 401


def test_rate_limiting_can_be_disabled_for_tests():
    app = make_app(enable_rate_limit=False, rate_limit_per_minute=1)
    client = TestClient(app)
    assert {client.get(f"{API}/me/events").status_code for _ in range(5)} == {401}


def test_refusals_of_the_same_kind_share_one_body():
    app = make_app()
    client = TestClient(app)
    bodies = {
        client.get(f"{API}/me/events", headers=h).text for h in ({}, {"Authorization": "Bearer x"})
    }
    assert bodies == {'{"error":"unauthorized"}'}
