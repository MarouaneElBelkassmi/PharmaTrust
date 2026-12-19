"""A16: every ATTACK_ALERT reaches a human (log, webhook, e-mail) without any score or biometric
data, and the auditor gets alert and lockout statistics."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.audit.alerts import AlertMessage, EmailAlertSink, WebhookAlertSink, build_alert_sinks
from app.contracts.audit import AuditEventType
from app.contracts.common import Role
from tests.helpers import (
    API,
    enrol_biometrics,
    make_settings,
    make_user,
    propose_change,
    user_headers,
)

FORBIDDEN = ("score", "image", "template", "vector", "embedding", "minutiae", "raw")


class Recipient:
    def __init__(self):
        self.received: list[AlertMessage] = []

    def __call__(self, message: AlertMessage) -> None:
        self.received.append(message)


def _attack(app, client):
    app.state.services.formula.seed_demo()
    author = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, author, 5)
    response = propose_change(
        client, author, "active_ingredient_dose", "505", face_kwargs={"moire": 60}
    )
    assert response.status_code == 401
    return author


def _assert_clean(payload: dict) -> None:
    text = json.dumps(payload).lower()
    for fragment in FORBIDDEN:
        assert fragment not in text, fragment


def test_a_presentation_attack_notifies_the_recipient(app, client):
    recipient = Recipient()
    app.state.services.audit.alert_hooks.append(recipient)
    author = _attack(app, client)
    assert len(recipient.received) == 1
    alert = recipient.received[0]
    assert alert.cause == "presentation_attack_suspected"
    assert alert.subject == str(author.subject_id)
    _assert_clean(alert.as_dict())


def test_the_alert_has_only_whitelisted_fields(app):
    recipient = Recipient()
    audit = app.state.services.audit
    audit.alert_hooks.append(recipient)
    audit.append(
        AuditEventType.ATTACK_ALERT,
        "system",
        "tampered_change_request",
        subject="s-1",
        details={"change_request": "cr-1", "action": "refused", "level": "N4"},
    )
    assert set(recipient.received[0].as_dict()) == {
        "seq",
        "ts",
        "type",
        "cause",
        "subject",
        "action",
        "change_request",
    }


def test_other_events_do_not_alert(app):
    recipient = Recipient()
    audit = app.state.services.audit
    audit.alert_hooks.append(recipient)
    audit.append(AuditEventType.AUTH_ATTEMPT, "x", "refused", details={"cause": "bad_signature"})
    assert recipient.received == []


def test_a_failing_recipient_never_breaks_the_request(app, client):
    def broken(_message):
        raise OSError("mail server down")

    app.state.services.audit.alert_hooks.append(broken)
    _attack(app, client)  # still refused with 401, not a 500


def test_the_webhook_receives_the_alert_as_json():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - http.server API
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.headers["Content-Type"], json.loads(body)))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    sink = WebhookAlertSink(f"http://127.0.0.1:{server.server_port}/hook")
    sink(AlertMessage(seq=7, ts="2026-12-09T00:00:00+00:00", cause="pin_guessing_suspected"))
    thread.join(5)
    server.server_close()
    content_type, payload = received[0]
    assert content_type == "application/json"
    assert payload["cause"] == "pin_guessing_suspected" and payload["seq"] == 7
    _assert_clean(payload)


def test_the_webhook_refuses_non_http_urls():
    with pytest.raises(ValueError):
        WebhookAlertSink("file:///etc/passwd")


def test_the_email_sink_sends_one_message(monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def send_message(self, message):
            sent.append(("send", message["To"], message["Subject"], message.get_content()))

    monkeypatch.setattr("app.audit.alerts.smtplib.SMTP", FakeSMTP)
    EmailAlertSink("smtp.example", 25, "pharmatrust@example", "soc@example")(
        AlertMessage(seq=3, ts="t", cause="presentation_attack_suspected", subject="s-1")
    )
    assert sent[0] == ("connect", "smtp.example", 25)
    _, to, subject, content = sent[1]
    assert to == "soc@example" and "presentation_attack_suspected" in subject
    _assert_clean({"body": content})


def test_sinks_are_built_from_the_settings():
    settings = make_settings(
        alert_webhook_url="https://soc.example/hook",
        alert_smtp_host="smtp.example",
        alert_email_from="a@example",
        alert_email_to="b@example",
    )
    kinds = {type(s).__name__ for s in build_alert_sinks(settings)}
    assert kinds == {"LogAlertSink", "WebhookAlertSink", "EmailAlertSink"}
    assert {type(s).__name__ for s in build_alert_sinks(make_settings())} == {"LogAlertSink"}


def test_the_auditor_gets_alert_and_lockout_statistics(app, client):
    _attack(app, client)
    headers, _ = user_headers(app, Role.AUDITOR)
    stats = client.get(f"{API}/audit/stats", headers=headers)
    assert stats.status_code == 200, stats.text
    body = stats.json()
    assert body["attack_alerts"] >= 1
    assert body["alerts_by_cause"]["presentation_attack_suspected"] >= 1
    assert "biometric_lockouts" in body and "suspensions" in body
    _assert_clean(body)


@pytest.mark.parametrize("role", [Role.READER, Role.SEC_ADMIN, Role.QA_APPROVER])
def test_only_the_auditor_reads_the_statistics(app, client, role):
    headers, _ = user_headers(app, role)
    assert client.get(f"{API}/audit/stats", headers=headers).status_code == 403
