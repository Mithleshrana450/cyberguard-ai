"""Command line: enroll | run | status | snmp-profile | test-check.

Exit codes: 0 ok, 1 error, 2 usage, 3 credential invalid or revoked (the
service manager should not restart the agent in that case).
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import logging.handlers
import os
import signal
import sys
import threading

from . import VERSION, netcheck, snmp
from .client import AgentError, AuthError, TransientError
from .config import ConfigError, State
from .runner import Agent, enroll

EXIT_REVOKED = 3


def _setup_logging(state: State, to_file: bool) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if to_file:
        try:
            state.dir.mkdir(parents=True, exist_ok=True)
            handlers.append(logging.handlers.RotatingFileHandler(state.dir / "agent.log", maxBytes=1_000_000,
                                                                 backupCount=3, encoding="utf-8"))
        except OSError:
            pass
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=handlers)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberguard_agent", description="CyberGuard endpoint monitoring agent")
    parser.add_argument("--version", action="version", version=f"CyberGuard agent {VERSION}")
    parser.add_argument("--state-dir", help="where the credential and log cursors are kept")
    sub = parser.add_subparsers(dest="command", required=True)
    p_enroll = sub.add_parser("enroll", help="enrol this machine with an enrolment token")
    p_enroll.add_argument("--server", required=True, help="CyberGuard URL, e.g. https://cyberguard.example.com")
    p_enroll.add_argument("--token", help="enrolment token (or set CYBERGUARD_ENROLL_TOKEN)")
    p_enroll.add_argument("--force", action="store_true", help="enrol again even if already enrolled")
    p_run = sub.add_parser("run", help="run the agent")
    p_run.add_argument("--once", action="store_true", help="one heartbeat, inventory and log pass, then exit")
    sub.add_parser("status", help="show enrolment state")
    p_snmp = sub.add_parser("snmp-profile", help="manage SNMP v2c communities used in collector mode "
                                                 "(stored only on this machine)")
    p_snmp.add_argument("action", choices=["set", "list", "remove"])
    p_snmp.add_argument("name", nargs="?", default="default", help="profile name (default: default)")
    p_test = sub.add_parser("test-check", help="run one network check from this machine and print the result")
    p_test.add_argument("type", choices=["icmp", "tcp", "snmp"])
    p_test.add_argument("target")
    p_test.add_argument("--port", type=int)
    p_test.add_argument("--profile", default="default", help="SNMP profile (snmp checks)")
    p_test.add_argument("--timeout-ms", type=int, default=2000)
    args = parser.parse_args(argv)

    state = State(args.state_dir)
    _setup_logging(state, to_file=args.command == "run")
    log = logging.getLogger("cyberguard_agent")
    try:
        if args.command == "enroll":
            token = args.token or os.environ.get("CYBERGUARD_ENROLL_TOKEN", "")
            if not token:
                parser.error("an enrolment token is required (--token or CYBERGUARD_ENROLL_TOKEN)")
            result = enroll(state, args.server, token, force=args.force)
            verb = "Re-enrolled" if result["re_enrolled"] else "Enrolled"
            print(f"{verb} as device {result['device_id']}. State saved in {state.dir}")
            return 0
        if args.command == "status":
            data = state.load()
            if not data.get("credential"):
                print(f"Not enrolled (state directory {state.dir}).")
                return 1
            cred = data["credential"]
            print(f"Server:     {data.get('server')}\nDevice:     {data.get('device_id')}\n"
                  f"Credential: {cred[:12]}... (hidden)\nEnrolled:   {data.get('enrolled_at')}\n"
                  f"Interval:   {data.get('heartbeat_interval')}s\nCursors:    {state.cursors() or '(none yet)'}")
            return 0
        if args.command == "snmp-profile":
            return _snmp_profile(state, args.action, args.name, parser)
        if args.command == "test-check":
            return _test_check(state, args)
        stop = threading.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, lambda *_: stop.set())
            except (ValueError, OSError):
                pass
        agent = Agent(state, stop=stop)
        if args.once:
            result = agent.once()
            print(f"Heartbeat and inventory sent; {result['events_sent']} events forwarded.")
            for s in result["sources"]:
                print(f"  {s['name']}: {s['status']} - {s['detail']}")
            col = result.get("collector")
            if col:
                print(f"Collector: {col['checks']} checks run, {col['sent']} results accepted, "
                      f"{col.get('discovery', 0)} discovery jobs.")
            return 0
        agent.run()
        return 0
    except AuthError as exc:
        log.error("The server rejected this device's credential (%s). The device was revoked or re-enrolled "
                  "elsewhere; enrol it again with a new token. Stopping.", exc)
        return EXIT_REVOKED
    except (AgentError, ConfigError, TransientError) as exc:
        log.error("%s", exc)
        return 1


def _snmp_profile(state: State, action: str, name: str, parser) -> int:
    if not netcheck.re.match(r"^[A-Za-z0-9_.-]{1,40}$", name):
        parser.error("profile names use letters, digits, '.', '_' and '-' (max 40)")
    profiles = state.snmp_profiles()
    if action == "list":
        print("\n".join(sorted(profiles)) or "(no SNMP profiles)")
        return 0
    if action == "remove":
        profiles.pop(name, None)
        state.save_snmp_profiles(profiles)
        print(f"Removed SNMP profile {name!r}.")
        return 0
    community = os.environ.get("CYBERGUARD_SNMP_COMMUNITY") or getpass.getpass(f"SNMP v2c community for {name!r}: ")
    if not community or len(community) > 128:
        parser.error("community must be 1-128 characters")
    profiles[name] = {"version": "2c", "community": community}
    state.save_snmp_profiles(profiles)
    print(f"Saved SNMP profile {name!r} in {state.dir} (not sent to the server).")
    return 0


def _test_check(state: State, args) -> int:
    try:
        if args.type == "icmp":
            result = netcheck.ping(args.target, args.timeout_ms)
        elif args.type == "tcp":
            if not args.port:
                print("tcp checks need --port")
                return 2
            result = netcheck.tcp(args.target, args.port, args.timeout_ms)
        else:
            profile = state.snmp_profiles().get(args.profile)
            if not profile:
                print(f"SNMP profile {args.profile!r} is not configured (snmp-profile set {args.profile}).")
                return 1
            client = snmp.SnmpClient(args.target, profile["community"], args.port or 161, args.timeout_ms / 1000)
            data = snmp.poll_interfaces(client)
            result = {"ok": True, "sys_name": data["sys_name"], "sys_descr": data["sys_descr"][:120],
                      "uptime_seconds": data["sys_uptime_seconds"],
                      "interfaces": [f"{i}: {v['name']} {v['oper_status']}" for i, v in sorted(data["interfaces"].items())]}
    except (netcheck.CheckError, snmp.SnmpError, OSError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
