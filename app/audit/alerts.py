"""Operational alerts: every ATTACK_ALERT written to the audit log is also pushed to people.

Sinks: the application log (always), a webhook (PHARMATRUST_ALERT_WEBHOOK_URL) and e-mail
(PHARMATRUST_ALERT_SMTP_HOST, ALERT_EMAIL_FROM, ALERT_EMAIL_TO). A message carries only
whitelisted fields (sequence number, time, cause, pseudonymous subject, action, change request):
never a score, an image or a template (hard rules 1 and 2). The full context stays in the audit
log, which the auditor reads with the sequence number.
"""

import json
import logging
import smtplib
import urllib.request
from dataclasses import asdict, dataclass
from email.message import EmailMessage

log = logging.getLogger("pharmatrust.alerts")

ALERT_DETAIL_KEYS = ("action", "change_request")


@dataclass(frozen=True)
class AlertMessage:
    seq: int
    ts: str
    cause: str
    subject: str | None = None
    action: str | None = None
    change_request: str | None = None
    type: str = "attack_alert"

    @classmethod
    def from_event(cls, event) -> "AlertMessage":
        details = {k: str(event.details[k]) for k in ALERT_DETAIL_KEYS if k in event.details}
        return cls(
            seq=event.seq,
            ts=event.ts.isoformat(),
            cause=event.outcome,
            subject=event.subject,
            **details,
        )

    def as_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}

    def summary(self) -> str:
        parts = [f"{k}={v}" for k, v in self.as_dict().items()]
        return "PharmaTrust ATTACK ALERT: " + " ".join(parts)


class LogAlertSink:
    def __call__(self, message: AlertMessage) -> None:
        log.warning(message.summary())


class WebhookAlertSink:
    def __init__(self, url: str, timeout: float = 5.0):
        if not url.startswith(("https://", "http://")):
            raise ValueError("the alert webhook must be an http(s) URL")
        self.url, self.timeout = url, timeout

    def __call__(self, message: AlertMessage) -> None:
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self.url,
            data=json.dumps(message.as_dict()).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout):  # noqa: S310  # nosec B310
            pass


class EmailAlertSink:
    def __init__(self, host: str, port: int, sender: str, recipient: str):
        self.host, self.port, self.sender, self.recipient = host, port, sender, recipient

    def __call__(self, message: AlertMessage) -> None:
        mail = EmailMessage()
        mail["From"], mail["To"] = self.sender, self.recipient
        mail["Subject"] = f"[PharmaTrust] attack alert: {message.cause}"
        mail.set_content(
            message.summary() + "\n\nDetails: audit log event #" + str(message.seq) + "\n"
        )
        with smtplib.SMTP(self.host, self.port, timeout=10) as smtp:
            smtp.send_message(mail)


def build_alert_sinks(settings) -> list:
    sinks: list = [LogAlertSink()]
    if settings.alert_webhook_url:
        sinks.append(WebhookAlertSink(settings.alert_webhook_url))
    if settings.alert_smtp_host and settings.alert_email_from and settings.alert_email_to:
        sinks.append(
            EmailAlertSink(
                settings.alert_smtp_host,
                settings.alert_smtp_port,
                settings.alert_email_from,
                settings.alert_email_to,
            )
        )
    return sinks


def deliver(hooks, event) -> None:
    """Send one alert to every hook. A failing hook is logged and never breaks the request."""
    message = AlertMessage.from_event(event)
    for hook in hooks:
        try:
            hook(message)
        except Exception:  # noqa: BLE001 - an alert channel being down must not refuse service
            log.exception("alert delivery failed (%s)", type(hook).__name__)
