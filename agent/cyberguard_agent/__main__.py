"""Command line: enroll | run | status.

Exit codes: 0 ok, 1 error, 2 usage, 3 credential invalid or revoked (the
service manager should not restart the agent in that case).
"""

from __future__ import annotations

import argparse
import logging
import logging.handlers
import os
import signal
import sys
import threading

from . import VERSION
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


if __name__ == "__main__":
    sys.exit(main())
