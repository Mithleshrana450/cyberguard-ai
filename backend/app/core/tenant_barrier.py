"""
The second barrier between organizations, inside the database.

`scoped()` and `get_owned_or_404()` in tenancy.py are the first one: every query names the organization. If a query
ever forgets to, PostgreSQL still hides the rows of other organizations. As soon as a request, an agent or a job is
known to belong to an organization, `enter()` makes its session work as the role `cyberguard_tenant` in every
transaction from then on. The row rules for that role come from the migration `c7e2a4f9d1b6`.

Work that has no organization (sign-in, platform administration, maintenance) keeps the normal role of the app.

The barrier is for mistakes in queries. It does not stop somebody who can run any SQL they like: they could switch
the role back.
"""

from sqlalchemy import event, text
from sqlalchemy.orm import Session

from app.core.config import settings

ROLE = "cyberguard_tenant"
_KEY = "tenant_barrier"
_ENTER = text(
    "SELECT set_config('role', :role, true), set_config('cyberguard.organization_id', :org, true), "
    "set_config('cyberguard.user_id', :person, true), set_config('cyberguard.platform_admin', :admin, true)"
)


def enter(db: Session, org_id, user_id=None, platform_admin: bool = False) -> None:
    """Keep this session inside one organization until it is closed. There is no way back out."""
    if not settings.DATABASE_TENANT_BARRIER or db.get_bind().dialect.name != "postgresql":
        return
    db.info[_KEY] = {"role": ROLE, "org": str(org_id), "person": str(user_id or ""),
                     "admin": "on" if platform_admin else ""}
    if db.in_transaction():
        db.execute(_ENTER, db.info[_KEY])


@event.listens_for(Session, "after_begin")
def _every_transaction(session, _transaction, connection) -> None:
    # The settings end with the transaction, so nothing is left on a connection that goes back to the pool.
    inside = session.info.get(_KEY)
    if inside:
        connection.execute(_ENTER, inside)
