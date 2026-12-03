"""Opt-in Slack/Discord webhook delivery with strict destination validation."""

import logging
import re
from urllib.parse import urlsplit

import httpx

logger = logging.getLogger(__name__)
_SLACK_PATH = re.compile(r"^/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+$")
_DISCORD_PATH = re.compile(r"^/api/webhooks/[0-9]{15,25}/[A-Za-z0-9._-]{20,}$")


def _provider(url: str) -> str | None:
    if not url or len(url) > 2048:
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port:
            return None
    except ValueError:
        return None
    if parsed.query or parsed.fragment:
        return None
    if parsed.hostname in {"hooks.slack.com", "hooks.slack-gov.com"} and _SLACK_PATH.fullmatch(
        parsed.path
    ):
        return "slack"
    if parsed.hostname == "discord.com" and _DISCORD_PATH.fullmatch(parsed.path):
        return "discord"
    return None


def send_notification(webhook_url: str | None, title: str, message: str) -> bool:
    """Send one short scan event. Unknown targets and delivery errors fail closed."""
    provider = _provider(webhook_url or "")
    if provider is None:
        return False
    text = f"{title[:160]}: {message[:500]}"
    if provider == "slack":
        payload = {"text": text, "mrkdwn": False}
    else:
        payload = {"content": text, "allowed_mentions": {"parse": []}}
    try:
        response = httpx.post(webhook_url, json=payload, timeout=3.0, follow_redirects=False)
        response.raise_for_status()
        return True
    except httpx.HTTPError:
        logger.warning("External scan notification delivery failed")
        return False
