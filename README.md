# Homelab Wazuh SIEM with Local AI Triage + Discord Alerts

A homelab-friendly Wazuh setup that:

1. **Installs** the Wazuh server and gets agents enrolled reliably, including on Proxmox VE / PBS, where the stock install command breaks.
2. **Scores alerts with your own local LLM.** Each serious alert gets a 1–10 risk score, a reason and a next step, and nothing leaves your network.
3. **Sends what matters to Discord.** It posts AI-scored medium and high alerts, tells you when the AI is down, and has a safety net for Wazuh's critical alerts that doesn't depend on the AI at all.

📺 Companion repo for the Barmine Tech video: `<VIDEO_URL>`

```
agents ──► Wazuh manager ──► level ≥ 10 ──► custom-llm.py ──► your local LLM
                │                                 │
                │                       ai-triage.json (verdicts)
                │                                 │
                │                     rules 100500–100503
                │                                 │
                └── level ≥ 13 (safety net) ──────┴──► custom-discord.py ──► Discord
```

## Guides

Follow them in order:

| # | Guide | What you'll have at the end |
|---|---|---|
| 01 | [Installing Wazuh: server + agents](docs/01-install.md) | An all-in-one Wazuh server and enrolled agents, using `install-agent.sh` |
| 02 | [AI alert triage with a local LLM](docs/02-ai-triage.md) | Every level 10+ alert scored by your model, visible in the dashboard |
| 03 | [Discord notifications](docs/03-discord-notifications.md) | Color-coded embeds for alerts that matter, plus a safety net |

## Repo layout

```
.
├── docs/
│   ├── 01-install.md
│   ├── 02-ai-triage.md
│   └── 03-discord-notifications.md
├── scripts/
│   └── install-agent.sh          # agent install/reinstall wrapper
├── integrations/
│   ├── custom-llm.py             # Wazuh -> local LLM triage
│   └── custom-discord.py         # Wazuh -> Discord notifier
├── config/
│   ├── ossec-snippets.xml        # blocks to add to the manager's ossec.conf
│   └── ai_triage_rules.xml       # rules 100500-100503
└── tests/
    ├── sample-alert-5712.json    # fake SSH brute-force alert
    ├── sample-ai-verdict.json    # fake AI high-risk verdict
    └── sample-critical-alert.json
```

## Requirements

- Ubuntu Server 24.04 VM for the manager (4 vCPU / 8 GB RAM / 50 GB+ disk)
- Wazuh 4.14.x (tested with 4.14.10)
- A local model server with an OpenAI-compatible `/v1/chat/completions` endpoint (Ollama, llama.cpp, vLLM, LM Studio, …)
- A Discord server where you can create a webhook

The Python scripts use **only the standard library** and run under Wazuh's bundled Python. There's nothing to `pip install`.

## Placeholders

Nothing in this repo is specific to anyone's network. Replace these with your own values:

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

**Secrets stay in `ossec.conf`, never in the scripts.** If you fork this repo, keep it that way: don't commit your `ossec.conf`, webhook URLs or API keys. The `.gitignore` helps, but check before you push.

## Security notes

- The AI **adds context only**. It never closes, deletes or suppresses an alert, and the level 13+ safety net makes sure critical alerts reach you even if the model is wrong or offline.
- The prompt scores **behavior, not source**. Internal IPs never lower a score, because a compromised internal host is exactly what an attacker would use.
- Log content is treated as **untrusted input**. The prompt and the input cleanup are designed against prompt injection through log fields such as usernames and user agents.
- This is a homelab project, not a commercial SOC product. Review the code before you run it on anything you care about.

## License

MIT. See [LICENSE](LICENSE).
