# 03 — Discord Notifications

The last piece: get the alerts that matter onto your phone, and leave the noise in the dashboard.

[`integrations/custom-discord.py`](../integrations/custom-discord.py) posts a color-coded Discord embed for three kinds of alert:

| Color | Alert | What it means |
|---|---|---|
| 🔴 Red | Rule 100502: AI risk 8–10 | Likely malicious, **look now** |
| 🟠 Amber | Rule 100501: AI risk 5–7 | Plausible security event, **look when you can** |
| ⚫ Grey | Rule 100503: triage failed | The model is down. Alerts aren't being scored |
| 🟣 Purple | Any Wazuh alert at level 13+ | Critical by Wazuh's own rules, **no AI involved** |

> Replace every `<PLACEHOLDER>` / `YOUR_...` value. See the [README](../README.md#placeholders).

---

## Why it's a separate script

`custom-llm.py` could post to Discord itself, but keeping the two apart is cleaner:

- **The triage script only scores. The notifier only notifies.**
- **Wazuh decides what gets sent**, through rule IDs and levels in `ossec.conf`. You can change the threshold, add a channel, or add email later without touching the AI code.
- If Discord is down or rate-limiting you, scoring keeps working, and the reverse is also true.

## Deciding what gets sent

The goal is **every alert that could help identify a real security event, and nothing that couldn't**. That's why the cutoff is AI risk **5 and up**, not 8 and up. The early signs of an attack (reconnaissance, failed attempts, scanning) usually score 5–7, and they're often the only warning you get before an attack succeeds. If you only send 8+, you find out once an attack has already worked.

Noise is filtered out further up the chain: Wazuh's level 10 threshold for triage, plus the risk 1–4 band, which goes to the dashboard only.

### Why there's a safety net

If Discord only received AI-scored alerts, the system would have three blind spots:

1. **The AI underrates a real attack.** A level 14 Wazuh alert scored 4 would never reach you. In effect, the AI would be suppressing it.
2. **The model is down.** Every alert becomes a triage failure, and the channel goes quiet. *A quiet channel looks the same as a calm night.*
3. **A bad reply from the model.** Same result as the model being down.

So there are two integrations:

- The **AI-scored one** sends 100501, 100502 and **100503**. The 100503 alerts mean you're *told* when triage breaks.
- The **safety net** sends Wazuh's own **level 13+** alerts straight to Discord, whatever the AI says.

**Why 13 and not 12?** Rule 100502 (AI high risk) is level 12. A safety net at 12 would catch every AI alert twice, once from each integration. Level 13 and up are Wazuh's own critical-severity rules (rootkits, integrity violations on key files and similar), and those deserve a notification regardless.

---

## Step 1: Create the webhook

In Discord, go to **Server Settings → Integrations → Webhooks → New Webhook**. Pick a dedicated channel (for example `#wazuh-alerts`), then click **Copy Webhook URL**.

> **Treat the webhook URL like a password.** Anyone who has it can post to your channel. Don't commit it, don't paste it in chats or issues, and blur it in screenshots and videos. If it leaks, delete the webhook and create a new one.

Test it from the Wazuh manager before Wazuh is involved:

```bash
curl -s -H "Content-Type: application/json" \
  -d '{"content":"test from wazuh manager"}' \
  "<DISCORD_WEBHOOK_URL>"
```

If the message appears in the channel, the network path and the URL are both good.

## Step 2: Install the script

```bash
sudo cp integrations/custom-discord.py /var/ossec/integrations/custom-discord.py
sudo chown root:wazuh /var/ossec/integrations/custom-discord.py
sudo chmod 750 /var/ossec/integrations/custom-discord.py
```

The naming and permission rules are the same as for the triage script.

Optional settings at the top of the script:

- `DASHBOARD_URL`: set it to `https://<WAZUH_DASHBOARD_IP>` and each embed links to your dashboard.
- `USERNAME`: the name the bot posts under.

## Step 3: Test it by hand

The repo includes sample alerts. Each command below should produce one embed:

```bash
PY=/var/ossec/framework/python/bin/python3
S=/var/ossec/integrations/custom-discord.py

sudo -u wazuh $PY $S tests/sample-ai-verdict.json      "" "<DISCORD_WEBHOOK_URL>"   # red
sudo -u wazuh $PY $S tests/sample-critical-alert.json  "" "<DISCORD_WEBHOOK_URL>"   # purple
```

If nothing shows up, check `/var/ossec/logs/discord-notify-errors.log`. The script never crashes integratord. It logs the reason and exits instead.

> Pasted the URL with a trailing space? The script strips it, but it's a common reason the `curl` test fails.

## Step 4: Add both integrations to `ossec.conf`

Add blocks 3 and 4 from [`config/ossec-snippets.xml`](../config/ossec-snippets.xml):

```xml
<ossec_config>
  <!-- AI-scored: medium + high + "triage is down" -->
  <integration>
    <name>custom-discord.py</name>
    <hook_url>YOUR_DISCORD_WEBHOOK_URL</hook_url>
    <rule_id>100501,100502,100503</rule_id>
    <alert_format>json</alert_format>
  </integration>

  <!-- Safety net: Wazuh's own critical alerts, no AI in the path -->
  <integration>
    <name>custom-discord.py</name>
    <hook_url>YOUR_DISCORD_WEBHOOK_URL</hook_url>
    <level>13</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

**Why the webhook goes here and not in the script:** `ossec.conf` can only be read by root and the wazuh group, while the script is meant to be shared, like this repo. Keeping secrets in config and logic in code is the reason both scripts can be published as-is.

Then restart:

```bash
sudo systemctl restart wazuh-manager
sudo grep integratord /var/ossec/logs/ossec.log | tail
```

## Step 5: End-to-end test

Run the SSH brute-force test from [guide 02, Step 6](02-ai-triage.md#step-6-restart-and-trigger-a-real-alert). About 10 to 30 seconds later (most of that is the model thinking) you should get an amber or red embed showing the AI's reason, the original rule, the agent, the source IP and a next step.

To test the **"triage is down"** path, stop your model server and run the test again. You should get a grey embed. Start the model again afterwards.

---

## Optional: separate channels by severity

Want red alerts somewhere that pings your phone, and amber ones in a quieter channel? Create two webhooks and split the rule IDs:

```xml
<integration>
  <name>custom-discord.py</name>
  <hook_url>YOUR_URGENT_WEBHOOK_URL</hook_url>
  <rule_id>100502</rule_id>
  <alert_format>json</alert_format>
</integration>
<integration>
  <name>custom-discord.py</name>
  <hook_url>YOUR_REVIEW_WEBHOOK_URL</hook_url>
  <rule_id>100501,100503</rule_id>
  <alert_format>json</alert_format>
</integration>
```

Keep the level 13 safety net pointed at the urgent channel.

## Troubleshooting

| Symptom | Check |
|---|---|
| No embeds at all | `grep integratord /var/ossec/logs/ossec.log`. Is the integration enabled? Are the permissions `750 root:wazuh`? |
| `HTTP Error 401/404` in the error log | The webhook was deleted or the URL is wrong |
| `HTTP Error 429` | Discord rate limit. The script retries, but a flood means a threshold is too low |
| AI alerts in the dashboard but not in Discord | Is the rule ID in the `<rule_id>` list? Is the score 1–4 (dashboard only, by design)? |
| Every alert appears twice | The safety-net level is ≤ 12, so it overlaps rule 100502 |

---

← [Back to the README](../README.md)
