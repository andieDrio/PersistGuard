"""Operator-only password provisioning for an existing, identity-linked account.

Passwords are entered through a hidden terminal prompt, never command arguments.
This command cannot create accounts, change roles, or grant platform access.
"""
import argparse
import getpass
import os
import re
from pathlib import Path
from uuid import UUID

from cryptography.fernet import Fernet
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from persistguard.auth import AuthenticatedUser
from persistguard.audit import commit_audit_event
from persistguard.browser_sessions import BrowserSessions, StoreUnavailable, login_key, normalized_login
from persistguard.models import User
def main():
    parser = argparse.ArgumentParser(description="Set/reset a browser login for an existing PersistGuard user; preserves all permissions.")
    parser.add_argument("--user-id",required=True,type=UUID)
    parser.add_argument("--username",required=True,help="Unique username (3–64 letters, digits, dots, underscores or hyphens).")
    parser.add_argument("--replace",action="store_true",help="Replace the existing password and invalidate its sessions.")
    parser.add_argument("--revoke",action="store_true",help="Disable this password login and invalidate its sessions.")
    args = parser.parse_args()
    directory = os.getenv("PERSISTGUARD_AUTH_DIRECTORY")
    key_path = os.getenv("PERSISTGUARD_SESSION_KEY_FILE")
    database_url = os.getenv("PERSISTGUARD_DATABASE_URL")
    if not directory or not key_path or not database_url:
        parser.error("Configure PERSISTGUARD_AUTH_DIRECTORY, PERSISTGUARD_SESSION_KEY_FILE, and PERSISTGUARD_DATABASE_URL.")
    # The operator must place this directory/key on protected local storage.
    # On Windows configure the documented ACL; chmod alone is not an ACL.
    key = Path(key_path)
    key.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not key.exists():
        with os.fdopen(os.open(key,os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600),"wb") as output:
            output.write(Fernet.generate_key())
    engine = create_engine(database_url)
    try:
        store = BrowserSessions(directory,key)
        with Session(engine) as session:
            user = session.get(User,args.user_id)
            if user is None or not user.identity_issuer or not user.identity_subject:
                parser.error("Use an existing account with an issuer/subject identity binding.")
            login = normalized_login(args.username)
            if not re.fullmatch(r"[a-z0-9._-]{3,64}",login):
                parser.error("Use a username of 3–64 letters, digits, dots, underscores or hyphens.")
            existing = store.credential(login)
            if existing and existing["user_id"] != str(user.id):
                parser.error("This username is already bound to another user.")
            actor = AuthenticatedUser("local-operator",user.id,user.organization_id,user.role,True,user.platform_admin,user.organization_id)
            if args.revoke:
                if not existing:
                    parser.error("No password login exists for this account/username.")
                (Path(directory)/"credentials"/(login_key(login)+".enc")).unlink()
                action = "auth.password.revoke"
            else:
                if existing and not args.replace:
                    parser.error("Login already exists; use --replace to reset its password.")
                password = getpass.getpass("New PersistGuard password (12–128 characters; hidden): ")
                confirmation = getpass.getpass("Confirm password (hidden): ")
                if password != confirmation:
                    parser.error("Passwords do not match.")
                store.provision(login,user.id,user.identity_issuer,user.identity_subject,password,replace=args.replace)
                password = confirmation = None
                action = "auth.password.replace" if existing else "auth.password.provision"
            try:
                commit_audit_event(session,actor,action,200,target_id=user.id)
            except Exception:
                # A failed operator action must not leave an unaudited new
                # credential active. Restore the prior credential binding.
                path = Path(directory)/"credentials"/(login_key(login)+".enc")
                if existing:
                    store.write(path,existing)
                else:
                    path.unlink(missing_ok=True)
                raise
            print("Password login updated for",login,"; account roles/platform grant unchanged.")
    except (StoreUnavailable,OSError,ValueError):
        parser.exit(1,"Password provisioning failed. Check protected authentication storage/configuration.\n")
    finally:
        engine.dispose()
if __name__ == "__main__":
    main()
