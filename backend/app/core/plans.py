"""
Subscription plan catalog (Phase 3.3b).

Plans are product configuration, kept in code so limits are reviewed like
any other change. `organizations.plan` holds the plan code. There is no
payment integration: a platform super-admin assigns plans.

`None` means "no plan limit" (hard safety caps elsewhere still apply, e.g.
asset_service.MAX_ASSETS_PER_ORG). Usage is always counted from real rows,
never from counters that could drift.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    code: str
    name: str
    scans_per_month: int | None
    max_assets: int | None
    max_seats: int | None
    max_teams: int | None
    max_schedules: int | None = None
    siem_events_per_day: int | None = 10_000
    siem_retention_days: int | None = 7
    max_ingest_keys: int | None = 3
    max_iocs: int | None = 1_000
    max_devices: int | None = 10
    max_monitors: int | None = 20
    network_retention_days: int | None = 7
    max_telemetry_sources: int | None = 2  # firewall syslog senders and flow exporters (Phase 4.6b)
    max_open_cases: int | None = 3  # forensic investigations that are not closed (Phase 4.8)


PLANS: dict[str, Plan] = {
    "free": Plan("free", "Free", scans_per_month=30, max_assets=25, max_seats=5, max_teams=3, max_schedules=3,
                 siem_events_per_day=10_000, siem_retention_days=7, max_ingest_keys=3, max_iocs=1_000, max_devices=10,
                 max_monitors=20, network_retention_days=7, max_telemetry_sources=2, max_open_cases=3),
    "pro": Plan("pro", "Pro", scans_per_month=500, max_assets=500, max_seats=25, max_teams=25, max_schedules=50,
                siem_events_per_day=500_000, siem_retention_days=30, max_ingest_keys=25, max_iocs=50_000, max_devices=250,
                max_monitors=500, network_retention_days=30, max_telemetry_sources=50, max_open_cases=100),
    "enterprise": Plan("enterprise", "Enterprise", scans_per_month=None, max_assets=None, max_seats=None,
                       max_teams=None, siem_events_per_day=5_000_000, siem_retention_days=90,
                       max_ingest_keys=None, max_iocs=None, max_devices=None,
                       max_monitors=None, network_retention_days=90, max_telemetry_sources=None, max_open_cases=None),
}

DEFAULT_PLAN = "free"


def get_plan(code: str | None) -> Plan:
    """Unknown codes fall back to the most restrictive plan, never to unlimited."""
    return PLANS.get(code or DEFAULT_PLAN, PLANS[DEFAULT_PLAN])
