# CyberGuard endpoint agent

A small monitoring agent for Windows and Linux servers and workstations. It reports to your CyberGuard organization:

- **Health:** CPU, memory, fixed-disk usage, uptime and IP addresses. Sent every 60 seconds by default; you can change the interval per device in CyberGuard.
- **Inventory:** OS name and version, and installed software (name, version, publisher). Sent once a day.
- **Security events,** sent to the SIEM, where the built-in detection rules run on them:
  - **Linux:** SSH and console sign-ins (successful and failed), `sudo`, `su`, and account and group changes. Read from `/var/log/auth.log` or `/var/log/secure`, or from the systemd journal.
  - **Windows** (Security event log): interactive, network and RDP sign-ins; failed sign-ins; new accounts; lockouts; changes to privileged groups; and clearing of the audit log. Process-creation events (4688) are sent only if you turn them on (see below), because command lines can contain secrets.

**What it is not:** this is **monitoring only**. It does not block, quarantine or remove anything, and it is not antivirus or EDR. The server never sends commands to the agent. The only values the agent accepts from the server are the check-in interval (clamped to 30–3600 seconds) and whether an inventory upload is due.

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
```

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error |
| 3 | The credential was rejected (device revoked). systemd does not restart the agent after this. |

**Plain HTTP:** the agent refuses `http://` unless the server is on the same machine (`localhost`), so the credential never travels unencrypted.

**Process-creation events (Windows):** to turn them on, set `"process_events": true` in `state.json` and restart the task. Windows logs these events (4688) only if *Audit Process Creation* is enabled in its audit policy.

## Remove

1. Revoke the device in CyberGuard (Endpoints → device → Revoke).
2. Run `sudo bash install/uninstall-linux.sh` on Linux, or `.\install\uninstall-windows.ps1` (as Administrator) on Windows.

## Tests

```bash
python -m pytest -q tests
```
