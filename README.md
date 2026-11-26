# 🛡️ Homelab SIEM: Wazuh + Local AI Triage + Discord Alerts

**A self-hosted security monitoring stack that watches your homelab, uses your own AI model to decide which alerts actually matter, and sends those to Discord. Your logs never leave your network.**

📺 Companion repo for the Barmine Tech video: `(https://youtu.be/CPKPJsoro4I)`

---

## What is this?

[Wazuh](https://wazuh.com) is a free, open-source SIEM. It collects logs from every machine in your lab, matches them against thousands of detection rules, and raises alerts for things like brute-force attempts, rootkits, file tampering and vulnerable packages.

The problem is that **Wazuh raises a lot of alerts**, and most of them don't need you. If you turn notifications on, your phone buzzes all day and you start ignoring it. If you leave them off, you only find out about an attack when you happen to open the dashboard.

This project adds a decision-maker in the middle:

1. **Wazuh detects** an event, such as 8 failed SSH logins from one IP in two minutes.
2. **Your local LLM triages it.** The alert goes to a model running on your own hardware, which returns a risk score from 1 to 10, a plain-English reason and a suggested next step.
3. **Only real signal reaches you.** Plausible security events (risk 5+) go to Discord as color-coded alerts. Routine noise stays in the dashboard, where you can still search it.

There's also a **safety net**. Critical Wazuh alerts go straight to Discord without passing through the AI, and you're told if the AI stops responding. A broken or mistaken model can never silently hide an attack.

## How it works

```
   ┌────────────┐     ┌───────────────────────────────────────────────┐
   │  Agents    │     │              Wazuh Manager                    │
   │ (Proxmox,  │────►│  rules match ──► alert (level ≥ 10)           │
   │  VMs, PBS, │1514 │                       │                       │
   │  VPS, …)   │     │                       ▼                       │
   └────────────┘     │              custom-llm.py ─────────────────────────► Local LLM
                      │                       │     {"risk":8,"verdict":     (Ollama, llama.cpp,
                      │                       ▼      "malicious",...}         vLLM, LM Studio…)
                      │            ai-triage.json ◄────────────────────────┘
                      │                       │
                      │           rules 100500–100503
                      │      (low / suspicious / high / failed)
                      │                       │
                      │   level ≥ 13 ─────────┤ (safety net, no AI)
                      │                       ▼
                      │             custom-discord.py ───────────────────────► Discord
                      └───────────────────────────────────────────────┘
```

| What you get in Discord | When |
|---|---|
| 🔴 **High risk** (AI 8–10) | Likely malicious or an active compromise: look now |
| 🟠 **Suspicious** (AI 5–7) | Plausible security event: verify when you can |
| ⚫ **AI triage down** | The model is unreachable, so alerts aren't being scored |
| 🟣 **Critical** (Wazuh level 13+) | Serious by Wazuh's own rules, sent regardless of the AI |

## Features

- **Reliable agent installs.** `install-agent.sh` fixes the `lsb-release` / `dpkg -i` problem that leaves agents on Proxmox VE and PBS silently misconfigured. It also checks that the manager is reachable first and pins the agent version so `apt upgrade` can't break it.
- **Private AI triage.** Alerts are scored by a model you host yourself. No cloud API, no per-alert cost, and no logs sent to a third party.
- **Works with any OpenAI-compatible server**, including Ollama, llama.cpp, vLLM and LM Studio.
- **Scores behavior, not source.** An internal IP never lowers a score, because a compromised machine inside your network is exactly what lateral movement looks like.
- **Hardened against prompt injection.** Log fields that an attacker controls (usernames, URLs, user agents) are cleaned and clearly marked as untrusted data in the prompt.
- **Sees the whole attack.** For correlated alerts like SSH brute force, the model gets every event in the burst, not just the last log line.
- **Verdicts are Wazuh alerts too.** Search, graph and build dashboards on `rule.groups:ai_triage`, just like any other alert.
- **Deduplication.** One brute-force burst produces one AI call, not fifty.
- **Fails loudly.** If the model is down, you're told about it, instead of the channel just going quiet.
- **No dependencies.** Both integrations use only the Python standard library and run on Wazuh's bundled Python. There's nothing to `pip install`.
- **No secrets in code.** Webhook URLs and API keys live in `ossec.conf`, so the scripts are safe to share and fork.

## Quick start

For the full reasoning and troubleshooting, read the guides. In short:

```bash
# 1. Server: all-in-one Wazuh on Ubuntu 24.04
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a

# 2. Agents: on each host you want to monitor
sudo ./scripts/install-agent.sh <agent-name> <WAZUH_MANAGER_IP>

# 3. Integrations: on the manager
sudo cp integrations/custom-*.py /var/ossec/integrations/
sudo chown root:wazuh /var/ossec/integrations/custom-*.py
sudo chmod 750 /var/ossec/integrations/custom-*.py
sudo cp config/ai_triage_rules.xml /var/ossec/etc/rules/

# 4. Add the blocks from config/ossec-snippets.xml to /var/ossec/etc/ossec.conf,
#    fill in your model URL + Discord webhook, then:
sudo systemctl restart wazuh-manager
```

## The guides

Follow them in order. Each one explains *why* each step is done, not just what to type.

| # | Guide | What it covers |
|---|---|---|
| 01 | [**Installing Wazuh: server + agents**](docs/01-install.md) | Sizing the VM, the LVM disk trap, the install assistant, firewall ports, the agent install script, Proxmox/journald, offsite agents over Tailscale, recovering a broken install |
| 02 | [**AI alert triage with a local LLM**](docs/02-ai-triage.md) | How the pipeline works, configuring the model and prompt, installing and testing the integration, verdict rules, loop prevention, tuning |
| 03 | [**Discord notifications**](docs/03-discord-notifications.md) | Creating the webhook, choosing what gets sent and why, the safety net, end-to-end testing, splitting channels by severity |

## Repo layout

```
.
├── README.md
├── docs/
│   ├── 01-install.md               # server + agent installation
│   ├── 02-ai-triage.md             # local LLM risk scoring
│   └── 03-discord-notifications.md # alerting
├── scripts/
│   └── install-agent.sh            # agent install/reinstall wrapper
├── integrations/
│   ├── custom-llm.py               # Wazuh -> local LLM triage
│   └── custom-discord.py           # Wazuh -> Discord notifier
├── config/
│   ├── ossec-snippets.xml          # blocks to add to the manager's ossec.conf
│   └── ai_triage_rules.xml         # custom rules 100500-100503
└── tests/
    ├── sample-alert-5712.json      # fake SSH brute-force alert
    ├── sample-ai-verdict.json      # fake AI high-risk verdict
    └── sample-critical-alert.json  # fake level 13 rootcheck alert
```

## Requirements

| Component | Requirement |
|---|---|
| Wazuh manager | Ubuntu Server 24.04 VM: 4 vCPU, 8 GB RAM, 50 GB+ disk, static IP |
| Wazuh version | 4.14.x (tested with 4.14.10) |
| Agents | Any Debian-based host for the script (Debian, Ubuntu, Proxmox VE, PBS). Other operating systems can use Wazuh's own installers |
| AI | A model server with an OpenAI-compatible `/v1/chat/completions` endpoint and a decent instruct model (7B+, larger gives better reasons) |
| Alerts | A Discord server where you can create a webhook |

## Placeholders

Nothing in this repo is tied to a specific network. Replace these with your own values:

| Placeholder | Where | Example |
|---|---|---|
| `<WAZUH_MANAGER_IP>` | install script, docs, `LAB_CONTEXT` | `10.0.0.5` |
| `<WAZUH_MANAGER_TAILSCALE_IP>` | docs (offsite agents) | `100.x.y.z` |
| `<WAZUH_DASHBOARD_IP>` | `custom-discord.py` (optional) | usually the same as the manager IP |
| `<ENROLLMENT_PASSWORD>` | docs (optional hardening) | a long random string |
| `<AI_ENDPOINT_URL>` / `YOUR_AI_ENDPOINT_URL` | `ossec.conf` | `http://10.0.0.20:11434/v1/chat/completions` |
| `<AI_HOST>` | docs | the IP or hostname of your model server |
| `YOUR_AI_API_KEY` | `ossec.conf` (only if needed) | |
| `<MODEL_NAME>` | `custom-llm.py` | `qwen2.5:14b-instruct` |
| `<ADMIN_WORKSTATION_IP>`, `<SUBNET_CIDR>` | `custom-llm.py` `LAB_CONTEXT` | `10.0.0.50`, `10.0.0.0/24` |
| `<DISCORD_WEBHOOK_URL>` / `YOUR_DISCORD_WEBHOOK_URL` | `ossec.conf` | `https://discord.com/api/webhooks/…` |
| `<TEST_AGENT_IP>` | docs (testing) | any enrolled agent |

> ⚠️ **Never commit your real `ossec.conf`, webhook URLs or API keys.** The included `.gitignore` covers the common files, but check before you push a fork.

## Design principles

- **The AI adds context. It never takes anything away.** It can't close, delete or suppress an alert. At worst a wrong score means an alert stays in the dashboard, and the level 13+ safety net still catches the critical ones.
- **Detection stays with Wazuh.** Its rules do the cheap, fast filtering, and the model only sees alerts that are already serious. That keeps GPU load low and makes the model's decisions easier to check.
- **Quiet has to mean quiet.** Every failure path (model down, bad reply, webhook error) is either logged or sent to Discord, so a silent channel actually means nothing is happening.
- **Shareable by default.** Logic lives in the scripts and secrets live in config, so anyone can fork this without leaking anything.

## Limitations

- An LLM can be confidently wrong. Treat its score as a second opinion, especially in the first week while you tune the prompt.
- Triage speed depends on your hardware. Expect a few seconds to around 30 seconds per alert on a single consumer or older datacenter GPU.
- This is a homelab project, not a commercial SOC product. Review the code before you run it on anything you care about.

## Contributing

Issues and pull requests are welcome, especially:
- prompt improvements and real-world scoring examples (with IPs and hostnames removed)
- tested results with other model servers or models
- notifiers for other services (ntfy, Gotify, Slack, Matrix, …)

## License

MIT. See [LICENSE](LICENSE).

---

*Built and tested in the Barmine Tech homelab. If this helped you, consider subscribing on YouTube.*
