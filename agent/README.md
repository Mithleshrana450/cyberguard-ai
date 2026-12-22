# CyberGuard endpoint agent

A small monitoring agent for Windows and Linux servers and workstations. It reports to your CyberGuard organization:

- **Health:** CPU, memory, fixed-disk usage, uptime and IP addresses. Sent every 60 seconds by default; you can change the interval per device in CyberGuard.
- **Inventory:** OS name and version, and installed software (name, version, publisher). Sent once a day.
- **Security events,** sent to the SIEM, where the built-in detection rules run on them:
  - **Linux:** SSH and console sign-ins (successful and failed), `sudo`, `su`, and account and group changes. Read from `/var/log/auth.log` or `/var/log/secure`, or from the systemd journal.
  - **Windows** (Security event log): interactive, network and RDP sign-ins; failed sign-ins; new accounts; lockouts; changes to privileged groups; and clearing of the audit log. Process-creation events (4688) are sent only if you turn them on (see below), because command lines can contain secrets.

**What it is not:** this is **monitoring only**. It does not block, quarantine or remove anything, and it is not antivirus or EDR. The server never sends commands to the agent. The only values the agent accepts from the server are the check-in interval (clamped to 30–3600 seconds), whether an inventory upload is due, and, in collector mode, the network checks to run (validated by the agent: fixed check types, IP or hostname targets, no shell) and which syslog and flow senders to accept on which ports (IP addresses or networks, ports 1024–65535).

**What it never collects:** files, browsing history, keystrokes, screenshots, process lists or user documents. The machine's ID is hashed on the device before it is sent. When the agent starts for the first time, it reads each log from the current end; existing log history is not uploaded.

## Requirements

- Python 3.9 or newer. The agent uses only the standard library, so there is nothing to `pip install`.
- Linux with systemd, or Windows 10/11 or Windows Server 2016 or newer.
- Outbound HTTPS to your CyberGuard address. No inbound ports are needed.

## Install

1. In CyberGuard, go to **Endpoints → Enrol devices** and create an enrolment token. The token is shown only once. It expires, has a use limit and can be revoked.
2. Get this `agent` folder onto the machine, either with `git clone https://github.com/Mithleshrana450/cyberguard-ai` or by downloading the repository as a ZIP.
3. Run the command CyberGuard shows you, from inside the `agent` folder.

**Linux** (as root):

```bash
sudo bash install/install-linux.sh --server https://your-cyberguard-address --token cge_...
```

The agent runs as the unprivileged user `cyberguard-agent` under a hardened systemd unit (read-only system, no privilege escalation, and it can write only to `/var/lib/cyberguard-agent`). The installer adds that user to the `adm` and `systemd-journal` groups, if those groups exist, so it can read authentication logs.

Logs: `journalctl -u cyberguard-agent -f`

**Windows** (Administrator PowerShell; Python installed for all users):

```powershell
powershell -ExecutionPolicy Bypass -File .\install\install-windows.ps1 -Server https://your-cyberguard-address -Token cge_...
```

The agent runs at startup as SYSTEM, through the scheduled task "CyberGuard Agent". SYSTEM is needed to read the Security event log. The credential is stored in `C:\ProgramData\CyberGuardAgent`, which only SYSTEM and Administrators can access. The log file is `agent.log` in that folder.

Windows SmartScreen or antivirus may warn about the scripts, because they are not code-signed.

If you install the agent again on the same machine, it re-enrols the existing device instead of creating a duplicate.

## Commands

```bash
python -m cyberguard_agent --state-dir DIR enroll --server URL --token TOKEN   # or set CYBERGUARD_ENROLL_TOKEN
python -m cyberguard_agent --state-dir DIR run [--once]
python -m cyberguard_agent --state-dir DIR status
python -m cyberguard_agent --state-dir DIR snmp-profile set|list|remove [NAME]
python -m cyberguard_agent --state-dir DIR test-check icmp|tcp|snmp TARGET [--port N] [--profile NAME] [--timeout-ms MS]
```

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error |
| 3 | The credential was rejected (device revoked). systemd does not restart the agent after this. |

**Plain HTTP:** the agent refuses `http://` unless the server is on the same machine (`localhost`), so the credential never travels unencrypted.

**Process-creation events (Windows):** to turn them on, set `"process_events": true` in `state.json` and restart the task. Windows logs these events (4688) only if *Audit Process Creation* is enabled in its audit policy.

## Collector mode (network monitoring)

Any enrolled agent (0.2.0+) can also act as a **network collector**. Turn it on under Network Monitoring → Collectors in CyberGuard; the agent starts within a minute, with no reinstall. Choose a machine that stays on and can reach the devices you want to watch. A collector then:

- runs **ping** (latency, loss), **TCP port** and **SNMP v2c** checks on the monitors assigned to it, and sends the results;
- runs **discovery** jobs that an admin queued with an explicit authorisation: a TCP connect check of 18 common ports across a private range of /24 or smaller. Nothing is exploited or logged into.

The collector uses the system `ping` with a fixed argument list (no shell). SNMP requests go only to private addresses, and only GET/GETNEXT/GETBULK are sent, never SET.

**SNMP community strings stay on the collector.** Store one per profile name; the monitor in CyberGuard refers only to the profile name:

```bash
# Linux (as installed by install-linux.sh)
cd /opt/cyberguard-agent
sudo -u cyberguard-agent python3 -m cyberguard_agent --state-dir /var/lib/cyberguard-agent snmp-profile set default
# Windows (PowerShell as Administrator)
cd "$env:ProgramFiles\CyberGuardAgent"
python -m cyberguard_agent --state-dir "$env:ProgramData\CyberGuardAgent" snmp-profile set default
```

The command prompts for the community without echoing it, or reads `CYBERGUARD_SNMP_COMMUNITY`. It is saved in `snmp.json` in the state folder, readable only by the agent's account. `snmp-profile list` shows profile names (never the community); `snmp-profile remove NAME` deletes one.

**Try a check by hand before adding a monitor:**

```bash
python -m cyberguard_agent --state-dir DIR test-check icmp 192.168.1.1
python -m cyberguard_agent --state-dir DIR test-check tcp 192.168.1.10 --port 443
python -m cyberguard_agent --state-dir DIR test-check snmp 192.168.1.1 --profile default
```

It prints the result as JSON and exits with 0 on success, 1 on failure.

**Linux ping permissions:** the systemd unit grants no capabilities, so ping uses unprivileged ICMP sockets. These need the service's group to be inside `net.ipv4.ping_group_range`, which systemd 243+ allows by default. If ping monitors report "ping is not permitted for the agent's account", use TCP monitors, or set `net.ipv4.ping_group_range = 0 2147483647` in `/etc/sysctl.d/`.

### Firewall syslog and NetFlow/IPFIX (0.3.0+)

When you register a source under Network Monitoring → Sources, the collector starts listening for it within a minute:

| What | Protocol | Default port | Formats |
|---|---|---|---|
| Firewall syslog | UDP and TCP (newline or octet-counted framing) | 5514 | Linux netfilter/UFW/firewalld, pfSense/OPNsense `filterlog`, FortiGate, Cisco ASA/FTD (auto-detected) |
| Flow export | UDP | 2055 | NetFlow v5, v9, IPFIX (IPv4 and IPv6) |

Ports can be changed per collector under Network Monitoring → Collectors. They must be 1024 or higher because the agent does not run as root, so point devices at 5514 rather than 514.

- **Only registered senders are accepted.** Packets and TCP connections from any other address are dropped before anything is read. Each sender is rate-limited (1,000 lines/s, bursts of 5,000) and the queue is bounded (20,000 lines); dropped lines are counted and shown on the source. Syslog has no authentication of its own, so also allow the port in the host firewall from the sender only, for example:
  ```bash
  sudo ufw allow proto udp from 192.168.1.1 to any port 5514
  sudo ufw allow proto tcp from 192.168.1.1 to any port 5514
  sudo ufw allow proto udp from 192.168.1.1 to any port 2055
  ```
  ```powershell
  New-NetFirewallRule -DisplayName "CyberGuard syslog" -Direction Inbound -Protocol UDP -LocalPort 5514 -RemoteAddress 192.168.1.1 -Action Allow
  New-NetFirewallRule -DisplayName "CyberGuard flows" -Direction Inbound -Protocol UDP -LocalPort 2055 -RemoteAddress 192.168.1.1 -Action Allow
  ```
- **Syslog lines** are forwarded every 2 seconds (up to 500 per request) and become SIEM events. While the server is unreachable they wait in memory, up to the queue limit.
- **Flows are summarised on the collector** into five-minute periods per exporter: totals by direction, the 100 largest conversations, external addresses (checked against your indicators on the server), scan-like fan-out and outbound volume per internal host. Individual flow records are not uploaded. Flows count in the period in which the collector receives them. If the exporter samples packets, the rate is reported with the summary and figures are left as exported.
- If a port is already in use, the collector keeps trying at each check-in and the error appears on the source in CyberGuard.

Device examples (replace `COLLECTOR` with the collector's address):

```text
pfSense / OPNsense   Status > System Logs > Settings > Remote logging: COLLECTOR:5514, Firewall events
FortiGate            config log syslogd setting / set status enable / set server "COLLECTOR" / set port 5514 / end
Cisco ASA            logging enable / logging trap informational / logging host inside COLLECTOR udp/5514
Linux (rsyslog)      kern.* @COLLECTOR:5514            (in /etc/rsyslog.d/60-cyberguard.conf)
Linux router flows   softflowd -i eth0 -n COLLECTOR:2055 -v 9
Cisco IOS flows      ip flow-export destination COLLECTOR 2055 / ip flow-export version 5
```

## Remove

1. Revoke the device in CyberGuard (Endpoints → device → Revoke).
2. Run `sudo bash install/uninstall-linux.sh` on Linux, or `.\install\uninstall-windows.ps1` (as Administrator) on Windows.

## Tests

```bash
python -m pytest -q tests
```
