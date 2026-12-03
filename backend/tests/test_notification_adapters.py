import httpx
from app.notification_adapters import send_notification


def test_slack_webhook_uses_plain_text_payload_and_no_redirects(monkeypatch):
    captured = {}

    class Response:
        def raise_for_status(self):
            return None

    def post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr("app.notification_adapters.httpx.post", post)
    sent = send_notification(
        "https://hooks.slack.com/services/T123/B456/abcdef0123456789",
        "Scan complete",
        "repo: 3 findings",
    )
    assert sent is True
    assert captured["json"]["mrkdwn"] is False
    assert captured["timeout"] == 3 and captured["follow_redirects"] is False


def test_discord_mentions_disabled_and_unsafe_targets_rejected(monkeypatch):
    payload = {}

    class Response:
        def raise_for_status(self):
            return None

    monkeypatch.setattr(
        "app.notification_adapters.httpx.post",
        lambda url, **kwargs: payload.update(kwargs) or Response(),
    )
    token = "A" * 32
    url = f"https://discord.com/api/webhooks/123456789012345/{token}"
    assert send_notification(url, "Scan failed", "inspect") is True
    assert payload["json"]["allowed_mentions"] == {"parse": []}

    def unexpected(*args, **kwargs):
        raise AssertionError("untrusted webhook destination was called")

    monkeypatch.setattr("app.notification_adapters.httpx.post", unexpected)
    assert send_notification("http://127.0.0.1/latest", "title", "body") is False
    assert send_notification("https://example.com/hook", "title", "body") is False
    assert (
        send_notification("https://hooks.slack.com.evil.test/services/T/B/x", "title", "body")
        is False
    )


def test_delivery_failures_are_not_raised(monkeypatch):
    def fail(*args, **kwargs):
        raise httpx.ConnectError("synthetic network failure")

    monkeypatch.setattr("app.notification_adapters.httpx.post", fail)
    assert (
        send_notification(
            "https://hooks.slack.com/services/T123/B456/abcdef0123456789", "title", "body"
        )
        is False
    )
