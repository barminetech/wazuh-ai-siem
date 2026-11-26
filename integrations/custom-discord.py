#!/var/ossec/framework/python/bin/python3
"""
custom-discord.py — Wazuh -> Discord notifier.

integratord runs this for the alerts selected by its <integration> block(s):
    argv[1] = alert file path
    argv[3] = Discord webhook URL (from <hook_url> in ossec.conf — never put it here)

It recognises three kinds of alert and formats each one differently:
  * AI verdict      (rule 100501 / 100502) -> amber / red embed with the AI's reasoning
  * AI triage error (rule 100503)          -> grey "AI triage is down" embed
  * Raw Wazuh alert (anything else, e.g. the level 13+ safety net) -> purple embed

Standard library only.
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

# ---------------- settings ----------------
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
ERROR_LOG = "/var/ossec/logs/discord-notify-errors.log"
DASHBOARD_URL = ""      # optional, e.g. "https://<WAZUH_DASHBOARD_IP>" -> adds a link
USERNAME = "Wazuh"      # display name of the webhook bot
# ------------------------------------------

RED, AMBER, BLUE, GREY, PURPLE = 0xE02424, 0xF59E0B, 0x3B82F6, 0x6B7280, 0x7C3AED


def log_error(msg):
    try:
        with open(ERROR_LOG, "a") as f:
            f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {msg}\n")
    except OSError:
        pass


def trim(value, limit):
    s = str(value) if value not in (None, "") else "n/a"
    return s if len(s) <= limit else s[: limit - 1] + "…"


def field(name, value, inline=True, limit=1000):
    return {"name": name, "value": trim(value, limit), "inline": inline}


def ai_embed(alert, t):
    try:
        risk = int(t.get("risk", 0))
    except (TypeError, ValueError):
        risk = 0
    label = "HIGH RISK" if risk >= 8 else "SUSPICIOUS" if risk >= 5 else "LOW"
    color = RED if risk >= 8 else AMBER if risk >= 5 else BLUE
    return {
        "title": trim(f"AI Triage: {label} ({risk}/10) — {str(t.get('verdict', '')).upper()}", 256),
        "description": trim(t.get("reason"), 1000),
        "color": color,
        "fields": [
            field("Original alert",
                  f"Rule {t.get('orig_rule_id')} (level {t.get('orig_level')}): {t.get('orig_description')}",
                  inline=False),
            field("Agent", t.get("agent_name"), limit=100),
            field("Source IP", t.get("srcip"), limit=100),
            field("Next step", t.get("next_step"), inline=False),
        ],
    }


def error_embed(alert, t):
    return {
        "title": "AI triage is DOWN — alert was not scored",
        "description": trim(f"The model could not score rule {t.get('orig_rule_id')} "
                            f"({t.get('orig_description')}). Check it in the dashboard manually.", 1000),
        "color": GREY,
        "fields": [
            field("Agent", t.get("agent_name"), limit=100),
            field("Error", t.get("reason"), inline=False, limit=500),
        ],
    }


def raw_embed(alert):
    rule = alert.get("rule") or {}
    data = alert.get("data") or {}
    return {
        "title": trim(f"Wazuh CRITICAL (level {rule.get('level')}): {rule.get('description')}", 256),
        "description": trim(f"```{alert.get('full_log', 'n/a')}```", 1500),
        "color": PURPLE,
        "fields": [
            field("Rule", rule.get("id"), limit=50),
            field("Agent", (alert.get("agent") or {}).get("name"), limit=100),
            field("Source IP", data.get("srcip"), limit=100),
            field("Groups", ", ".join(rule.get("groups") or []), inline=False, limit=300),
        ],
    }


def build_payload(alert):
    t = (alert.get("data") or {}).get("ai_triage")
    if isinstance(t, dict):
        embed = error_embed(alert, t) if t.get("status") == "error" else ai_embed(alert, t)
    else:
        embed = raw_embed(alert)
    embed["timestamp"] = alert.get("timestamp", "").replace("+0000", "+00:00") or None
    embed["footer"] = {"text": f"Wazuh alert {alert.get('id', '')}"}
    if DASHBOARD_URL:
        embed["url"] = DASHBOARD_URL
    if not embed["timestamp"]:
        del embed["timestamp"]
    return {"username": USERNAME, "embeds": [embed]}


def post(url, payload):
    req = urllib.request.Request(
        url.strip(),   # a trailing space in a pasted URL breaks the request
        json.dumps(payload).encode(),
        {"Content-Type": "application/json", "User-Agent": "wazuh-discord/1.0"},
    )
    ctx = ssl.create_default_context(cafile=CA_BUNDLE if os.path.exists(CA_BUNDLE) else None)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx):
                return
        except urllib.error.HTTPError as e:
            if e.code == 429:   # Discord rate limit: wait and retry
                retry = float(e.headers.get("Retry-After", "2") or 2)
                time.sleep(min(retry, 10))
                continue
            raise
    raise RuntimeError("gave up after repeated rate limiting")


def main():
    if len(sys.argv) < 4 or not sys.argv[3].strip():
        log_error(f"missing webhook URL / bad arguments: {sys.argv[1:2]}")
        sys.exit(1)
    with open(sys.argv[1]) as f:
        alert = json.load(f)
    try:
        post(sys.argv[3], build_payload(alert))
    except Exception as e:  # never crash integratord; just record why
        log_error(f"discord post failed for alert {alert.get('id')}: {e!r}")
        sys.exit(1)


if __name__ == "__main__":
    main()
