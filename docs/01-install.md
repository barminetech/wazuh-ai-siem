# 01 — Installing Wazuh: Server + Agents

This guide covers two things:

1. **The Wazuh server** — the manager, indexer and dashboard, all on one VM, using Wazuh's official installation assistant.
2. **The agents** — using [`scripts/install-agent.sh`](../scripts/install-agent.sh), a wrapper that avoids the dependency problems you can hit with the dashboard's copy-paste command (especially on Proxmox).

> Replace every `<PLACEHOLDER>` with your own value. The full list is in the [README](../README.md#placeholders).

---

## Part 1: The Wazuh server

### 1.1 Build the VM

| Resource | Minimum for a homelab | Why |
|---|---|---|
| OS | Ubuntu Server 24.04 LTS | Officially supported by the installation assistant |
| CPU | 4 vCPU | The indexer (OpenSearch) is the heavy part |
| RAM | 8 GB | Below this the indexer tends to fall over |
| Disk | 50 GB+ | Indexed alerts grow every day |
| Network | Static IP (or DHCP reservation) | Every agent points at this address. If it changes, every agent loses its manager |

#### Gotcha: check the disk after installing Ubuntu

By default the Ubuntu Server installer often gives the root logical volume only **about half** of the disk, and leaves the rest unallocated in the volume group. Wazuh fills that half quickly. When the disk is full, the indexer goes read-only (OpenSearch's "flood-stage watermark") and the install fails at **"Updating the internal users"** with an unhelpful error.

Check and fix this **before** you install:

```bash
df -h /            # how big is root?
sudo vgs           # is there VFree left in the volume group?

# give root all remaining space and grow the filesystem in one step
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
```

- `-l +100%FREE` adds all of the unallocated space to the volume.
- `-r` resizes the filesystem as well, so the new space is usable immediately.

### 1.2 Run the installation assistant

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

`-a` means **all-in-one**: indexer, manager and dashboard on this one host. It takes 5 to 15 minutes. When it finishes it prints the dashboard URL and the `admin` password. Save the password in your password manager.

> **Don't press Ctrl+C during the install.** Interrupting it (for example at "backing up the internal users") can leave a package half-removed in dpkg's database, and every reinstall after that fails. If that happens, see [Recovering from a broken install](#recovering-from-a-broken-install).

If you need the passwords again later:

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

Then open `https://<WAZUH_MANAGER_IP>` and log in as `admin`. The certificate warning is expected, because the installer creates a self-signed certificate.

### 1.3 Firewall: which ports and why

| Port | Direction | Purpose | Keep open? |
|---|---|---|---|
| 1514/tcp | agent → manager | Ongoing event traffic | Always |
| 1515/tcp | agent → manager | Enrollment (the agent asks for its key) | Only while enrolling new agents |
| 443/tcp | you → dashboard | Web UI | Only from your admin network |

Traffic always starts from the agent side. If your agents sit in a DMZ or another VLAN, you only need rules allowing **agent subnet → manager** on 1514 (and 1515 while you enroll). Nothing has to be opened back toward the DMZ.

**Optional hardening:** require a password to enroll, so a random machine can't register itself:

```bash
echo "<ENROLLMENT_PASSWORD>" | sudo tee /var/ossec/etc/authd.pass
sudo chmod 640 /var/ossec/etc/authd.pass && sudo chown root:wazuh /var/ossec/etc/authd.pass
# then set <use_password>yes</use_password> in the <auth> block of ossec.conf and restart
```

### 1.4 Fix the address the dashboard hands out

The dashboard's **Deploy new agent** wizard builds its install command with whatever server address it thinks it has. That can be wrong, for example a hostname that agents can't resolve. To make it always use the right address, set it in `/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml`:

```yaml
enrollment.dns: "<WAZUH_MANAGER_IP>"
```

Then restart the dashboard: `sudo systemctl restart wazuh-dashboard`.

---

## Part 2: Installing agents with the script

### 2.1 Why not just use the dashboard command?

The dashboard gives you something like:

```bash
wget https://packages.wazuh.com/.../wazuh-agent_X_amd64.deb && \
  sudo WAZUH_MANAGER='x.x.x.x' WAZUH_AGENT_NAME='host' dpkg -i ./wazuh-agent_X_amd64.deb
```

On minimal systems, **Proxmox VE and Proxmox Backup Server in particular**, this fails with:

```
dpkg: dependency problems prevent configuration of wazuh-agent:
 wazuh-agent depends on lsb-release; however: Package lsb-release is not installed.
```

The obvious fix, `apt install lsb-release`, makes things worse without telling you. Here's why:

- `dpkg -i` **doesn't resolve dependencies**. It unpacks the package and then stops before the *configure* step.
- The `WAZUH_MANAGER` and `WAZUH_AGENT_NAME` variables are **only read during that configure step**.
- When you later run `apt install lsb-release`, apt finishes configuring the agent for you, but in a new shell where those variables don't exist.

The result is an agent that starts up with **no manager address and the wrong name**. It looks like it's running but never shows up in the dashboard.

The fix is to install the `.deb` with **apt** instead of dpkg. apt pulls in `lsb-release` and runs the configure step in the same command, while the variables are still set. That's what the script does.

### 2.2 What the script does, step by step

| Step | Why |
|---|---|
| `set -euo pipefail` | Stops at the first error, so a failed download never goes on to purge your existing agent |
| Validates the name and the manager IP | An empty or invalid name would register garbage on the manager |
| Tests TCP 1514/1515 to the manager | Catches firewall or VPN ACL problems *before* you spend time on the install |
| `dpkg --purge` + `rm -rf /var/ossec` | Clears any half-installed copy from an earlier failed attempt |
| `apt-get install -y /tmp/wazuh-agent.deb` | Resolves dependencies **and** keeps the env vars for the configure step |
| `apt-mark hold wazuh-agent` | An agent can't be newer than its manager. This stops `apt upgrade` from upgrading it past the manager |
| Prints `<address>`, `<agent_name>` and the enrollment log | So you can confirm it worked without opening the dashboard |

### 2.3 Usage

Copy it to the host (or host it in your own Git server and `wget` it), then:

```bash
chmod +x install-agent.sh

# manager IP passed as an argument
sudo ./install-agent.sh pve-node1 <WAZUH_MANAGER_IP>

# or set DEFAULT_MANAGER at the top of the script once, then just pass the name
sudo ./install-agent.sh pve-node1
```

> **Version:** set `VERSION` at the top of the script to match your manager. Check the manager's version with `/var/ossec/bin/wazuh-control info`.

> **Warning:** the script purges any existing agent, including its enrollment key. Only run it on a host you're setting up from scratch, or one you intend to re-enroll.

**Naming rules:** use only letters, numbers, `-`, `_` and `.`. Each name must be **unique** on the manager. If you rebuild a host under the same name, remove the old entry on the manager first:

```bash
sudo /var/ossec/bin/manage_agents -l          # find the old ID
sudo /var/ossec/bin/manage_agents -r <ID>
```

### 2.4 Verify enrollment

On the agent:

```bash
grep -i agentd /var/ossec/logs/ossec.log | tail
```

A healthy enrollment looks like this:

```
Requesting a key from server: <WAZUH_MANAGER_IP>
Valid key received
Connected to the server ([<WAZUH_MANAGER_IP>]:1514/tcp)
```

On the manager:

```bash
sudo /var/ossec/bin/agent_control -l
```

If the agent loops on `Requesting a key from server`, it can't reach port 1515. Test it with `nc -zv <WAZUH_MANAGER_IP> 1515`.

---

## Part 3: Special cases

### Proxmox VE / PBS: logs live in journald

Proxmox doesn't install rsyslog by default, so there's often no `/var/log/auth.log` or `/var/log/syslog` for the agent to read. SSH logins, `pvedaemon` events and the rest are in the **systemd journal**. Wazuh 4.x reads the journal if you add this to the agent's `ossec.conf` (or push it to all agents from the manager through a group's `agent.conf`):

```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
</localfile>
```

Restart the agent afterwards: `systemctl restart wazuh-agent`.

### Offsite hosts over Tailscale (or another overlay VPN)

For a box outside your LAN, such as an offsite PBS on a VPS, pass the manager's **Tailscale IP** instead of its LAN IP:

```bash
sudo ./install-agent.sh offsite-pbs <WAZUH_MANAGER_TAILSCALE_IP>
```

If your tailnet uses a default-deny policy, enrollment fails silently. The agent just keeps requesting a key. Add a grant that opens only the Wazuh ports between tagged machines:

```jsonc
// Tailscale admin console → Access controls
"tagOwners": {
  "tag:wazuh-manager": ["autogroup:admin"],
  "tag:wazuh-agent":   ["autogroup:admin"]
},
"grants": [
  {
    "src": ["tag:wazuh-agent"],
    "dst": ["tag:wazuh-manager"],
    "ip":  ["tcp:1514", "tcp:1515"]
  }
]
```

Tag the manager `tag:wazuh-manager` and each remote agent `tag:wazuh-agent`. Tagging by role means a new offsite box only needs the tag, not a new rule.

---

## Recovering from a broken install

**The server install was interrupted**, so `wazuh-manager` is stuck half-installed and every reinstall fails:

```bash
dpkg -l | grep wazuh                       # look for status 'iF' / 'iU' / 'rc'
sudo dpkg --purge wazuh-manager            # try the normal way first
# if that errors with exit status 127 (its removal scripts are missing/broken):
sudo mkdir -p /root/dpkg-bak
sudo mv /var/lib/dpkg/info/wazuh-manager.* /root/dpkg-bak/
sudo dpkg --purge --force-remove-reinstreq wazuh-manager
```

Then re-run the assistant and overwrite the leftovers:

```bash
sudo bash ./wazuh-install.sh -a -o
```

**An agent is half-installed:** run `install-agent.sh` again. It purges and reinstalls cleanly.

---

**Next:** [02 — AI alert triage with a local LLM →](02-ai-triage.md)
