"""A11: challenge issuance is unauthenticated, so the store must be bounded."""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.auth.challenges import ChallengeLimitReached, ChallengeStore
from app.crypto.clock import ManualClock
from tests.helpers import API, make_app


def _store(**caps) -> ChallengeStore:
    return ChallengeStore(ManualClock(), 60, **caps)


def test_one_client_cannot_hold_more_than_its_share_of_active_challenges():
    store = _store(max_active=1000, max_per_client=5)
    for _ in range(5):
        store.issue("session", client="198.51.100.1")
    with pytest.raises(ChallengeLimitReached):
        store.issue("session", client="198.51.100.1")
    store.issue("session", client="198.51.100.2")  # another client is unaffected


def test_the_total_number_of_challenges_is_capped_whatever_the_clients():
    store = _store(max_active=100, max_per_client=5)
    for n in range(5000):
        try:
            store.issue("session", client=f"10.0.{n // 256}.{n % 256}")
        except ChallengeLimitReached:
            pass
    assert store.size() <= 100


def test_expired_and_used_challenges_free_their_slots():
    clock = ManualClock()
    store = ChallengeStore(clock, 60, max_active=10, max_per_client=2)
    first = store.issue("session", client="a")
    store.issue("session", client="a")
    store.consume(first.challenge_id)  # a used challenge no longer counts as active
    store.issue("session", client="a")
    with pytest.raises(ChallengeLimitReached):
        store.issue("session", client="a")
    clock.advance(timedelta(seconds=61))  # all expired
    store.issue("session", client="a")


def test_a_full_store_drops_finished_challenges_before_refusing():
    clock = ManualClock()
    store = ChallengeStore(clock, 60, max_active=3, max_per_client=3)
    for client in ("a", "b", "c"):
        store.issue("session", client=client)
    clock.advance(timedelta(seconds=61))
    store.issue("session", client="d")  # the expired ones are evicted, not the newcomer
    assert store.size() == 1


def test_a_late_replay_inside_the_grace_period_is_still_diagnosed_as_expired():
    clock = ManualClock()
    store = ChallengeStore(clock, 60, max_active=100, max_per_client=10)
    challenge = store.issue("session", client="a")
    clock.advance(timedelta(seconds=90))
    store.issue("session", client="b")  # a sweep happens here
    assert store.consume(challenge.challenge_id)[1] == "expired"


def test_the_api_answers_429_with_the_rate_limit_body_when_the_cap_is_hit():
    app = make_app(max_challenges_per_client=3)
    client = TestClient(app)
    codes = [
        client.post(f"{API}/auth/challenge", json={"purpose": "session"}).status_code
        for _ in range(5)
    ]
    assert codes == [200, 200, 200, 429, 429]
    response = client.post(f"{API}/auth/challenge", json={"purpose": "session"})
    assert response.json() == {"error": "rate_limited"} and "retry-after" in response.headers


def test_the_cap_is_per_real_client_behind_the_trusted_proxy():
    app = make_app(max_challenges_per_client=2, trusted_proxies="172.28.0.2")
    via_proxy = TestClient(app, client=("172.28.0.2", 40000))
    for who in ("198.51.100.1", "198.51.100.1", "198.51.100.2"):
        response = via_proxy.post(
            f"{API}/auth/challenge",
            json={"purpose": "session"},
            headers={"X-Forwarded-For": who},
        )
        assert response.status_code == 200
