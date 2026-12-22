"""CyberGuard endpoint monitoring agent.

Monitoring only: reports health, installed software and OS security events to
a CyberGuard server. It never executes anything the server sends; the only
values it accepts from the server are the heartbeat interval and whether an
inventory upload is due. Standard library only (Python 3.9+).
"""

VERSION = "0.2.0"
