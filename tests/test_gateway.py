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


# ---- A1: real client address behind a trusted reverse proxy -------------------------------------

PROXY = "172.28.0.2"  # the edge (Caddy) address in docker-compose.yml


def test_two_clients_behind_a_trusted_proxy_have_separate_counters():
    app, _ = _client(rate_limit_per_minute=2, trusted_proxies=PROXY)
    via_proxy = TestClient(app, client=(PROXY, 40000))
    alice = {"X-Forwarded-For": "198.51.100.10"}
    bob = {"X-Forwarded-For": "198.51.100.20"}
    for _ in range(2):
        via_proxy.get(f"{API}/me/events", headers=alice)
    assert via_proxy.get(f"{API}/me/events", headers=alice).status_code == 429
    assert via_proxy.get(f"{API}/me/events", headers=bob).status_code == 401  # own counter


def test_without_trusted_proxies_everyone_behind_the_proxy_shares_one_counter():
    """The bug A1 fixes, kept as the documented default: no proxy is trusted unless configured."""
    app, _ = _client(rate_limit_per_minute=2)
    via_proxy = TestClient(app, client=(PROXY, 40000))
    for _ in range(2):
        via_proxy.get(f"{API}/me/events", headers={"X-Forwarded-For": "198.51.100.10"})
    other = {"X-Forwarded-For": "198.51.100.20"}
    assert via_proxy.get(f"{API}/me/events", headers=other).status_code == 429


def test_a_forged_forwarded_header_on_a_direct_connection_is_ignored():
    app, _ = _client(rate_limit_per_minute=2, trusted_proxies=PROXY)
    attacker = TestClient(app, client=("203.0.113.66", 50000))
    for n in range(2):
        attacker.get(f"{API}/me/events", headers={"X-Forwarded-For": f"10.0.0.{n}"})
    forged = {"X-Forwarded-For": "10.0.0.99"}
    assert attacker.get(f"{API}/me/events", headers=forged).status_code == 429


def test_values_prepended_by_the_client_cannot_escape_the_limit():
    """The proxy appends the real address: only the right-most untrusted hop counts."""
    app, _ = _client(rate_limit_per_minute=2, trusted_proxies=f"{PROXY},10.9.0.0/16")
    via_proxy = TestClient(app, client=(PROXY, 40000))
    for n in range(2):
        chain = f"1.1.1.{n}, 198.51.100.10, 10.9.3.4"  # spoofed, real client, inner proxy
        via_proxy.get(f"{API}/me/events", headers={"X-Forwarded-For": chain})
    chain = "8.8.8.8, 198.51.100.10, 10.9.3.4"
    assert via_proxy.get(f"{API}/me/events", headers={"X-Forwarded-For": chain}).status_code == 429


def test_a_malformed_forwarded_header_falls_back_to_the_proxy_address():
    app, _ = _client(rate_limit_per_minute=1, trusted_proxies=PROXY)
    via_proxy = TestClient(app, client=(PROXY, 40000))
    via_proxy.get(f"{API}/me/events", headers={"X-Forwarded-For": "not-an-ip"})
    again = {"X-Forwarded-For": "still-not-an-ip"}
    assert via_proxy.get(f"{API}/me/events", headers=again).status_code == 429


def test_an_invalid_trusted_proxy_setting_refuses_to_start():
    import pytest

    with pytest.raises(ValueError):
        make_app(enable_rate_limit=True, trusted_proxies="caddy")
