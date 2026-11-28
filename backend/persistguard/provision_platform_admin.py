"""Operator-only local grant; never exposed as a customer API."""
import argparse
import os
from uuid import UUID
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from persistguard.models import User
from persistguard.auth import AuthenticatedUser
from persistguard.audit import commit_audit_event


def main():
    parser = argparse.ArgumentParser(description="Provision a Platform Admin grant for an existing Admin account.")
    parser.add_argument("--user-id", required=True, type=UUID)
    parser.add_argument("--revoke", action="store_true")
    args = parser.parse_args()
    engine = create_engine(os.environ["PERSISTGUARD_DATABASE_URL"])
    try:
        with Session(engine) as session:
            user = session.get(User, args.user_id)
            if user is None or user.role != "admin":
                parser.error("The account must exist and already have the Admin role.")
            user.platform_admin = not args.revoke
            actor = AuthenticatedUser("local-operator", user.id, user.organization_id, "admin", True)
            commit_audit_event(session, actor, "platform.grant.revoke" if args.revoke else "platform.grant.create", 200, target_id=user.id)
            print(f"Platform Admin grant {'revoked' if args.revoke else 'enabled'} for account {user.id}.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
