import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.network import NetworkHost, NetworkScan, NetworkScanStatus
from app.services.network_analysis import check_target_authorized
from app.services.network_scanner import scan_network


def run_network_scan(db: Session, user_id, target_range: str, organization_id=None) -> NetworkScan:
    if not settings.ALLOW_SERVER_SIDE_NETWORK_SCAN:
        # CG-06: a sweep from the API host scans the hosting provider's network,
        # not the customer's. Requires an enrolled collector (roadmap Phase 4).
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Server-side network scanning is disabled on this deployment. Network discovery requires "
            "an enrolled on-premises collector (coming in a later release) or "
            "ALLOW_SERVER_SIDE_NETWORK_SCAN=true on a self-hosted install inside your own network.",
        )
    auth_result = check_target_authorized(target_range)
    if not auth_result.is_authorized:
        # 403, not 422 - this isn't "malformed input," it's "this request
        # is not permitted," which is what 403 Forbidden means.
        raise HTTPException(status.HTTP_403_FORBIDDEN, auth_result.error)

    hosts = [str(ip) for ip in auth_result.network.hosts()] or [str(auth_result.network.network_address)]

    scan = NetworkScan(
        user_id=user_id,
        organization_id=organization_id,
        target_range=target_range,
        status=NetworkScanStatus.COMPLETED,
        hosts_scanned=len(hosts),
    )

    try:
        results = scan_network(hosts)
    except Exception as exc:  # noqa: BLE001 - a scan failure shouldn't crash the request
        scan.status = NetworkScanStatus.FAILED
        scan.error_message = str(exc)[:500]
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan

    scan.hosts_up = sum(1 for r in results if r.is_up)
    db.add(scan)
    db.flush()  # get scan.id without a full commit yet

    for r in results:
        db.add(
            NetworkHost(
                scan_id=scan.id,
                ip_address=r.ip_address,
                is_up=r.is_up,
                hostname=r.hostname,
                open_ports_json=json.dumps(r.open_ports),
            )
        )

    db.commit()
    db.refresh(scan)
    return scan
