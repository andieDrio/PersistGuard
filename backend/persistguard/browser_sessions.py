"""Opaque, revocable browser sessions on protected local disk; no tenant grants.

The store contains identity bindings only. Application roles and active state are
always resolved from the existing PostgreSQL account on every protected request.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken

COOKIE_NAME = "pg_browser_session"
SESSION_SECONDS = 8 * 60 * 60
TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")
COOKIE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def session_cookie_name():
    """Return the isolated cookie name configured for this application instance."""
    name = os.getenv("PERSISTGUARD_SESSION_COOKIE_NAME", COOKIE_NAME)
    if not COOKIE_NAME_PATTERN.fullmatch(name):
        raise ValueError("Invalid browser session cookie name")
    return name


class StoreUnavailable(Exception):
    pass


def normalized_login(value):
    return value.strip().casefold()


def login_key(value):
    return hashlib.sha256(normalized_login(value).encode("utf-8")).hexdigest()


def password_hash(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), n=32768, r=8, p=1, dklen=32, maxmem=64*1024*1024).hex()


def verify_password(password, credential):
    salt = credential["salt"] if credential else "00" * 16
    actual = password_hash(password, salt)
    return hmac.compare_digest(actual, credential["password_hash"] if credential else "00" * 32) and credential is not None


class BrowserSessions:
    def __init__(self, directory, key_file):
        self.directory = Path(directory)
        try:
            self.cipher = Fernet(Path(key_file).read_bytes().strip())
            for name in ("credentials", "sessions"):
                (self.directory / name).mkdir(mode=0o700, parents=True, exist_ok=True)
        except (OSError, ValueError) as error:
            raise StoreUnavailable from error

    @classmethod
    def configured(cls):
        directory = os.getenv("PERSISTGUARD_AUTH_DIRECTORY")
        key = os.getenv("PERSISTGUARD_SESSION_KEY_FILE")
        if not directory or not key:
            raise StoreUnavailable
        return cls(directory, key)

    def read(self, path, limit=32768):
        try:
            with path.open("rb") as source:
                raw = source.read(limit + 1)
            if len(raw) > limit:
                raise StoreUnavailable
            return json.loads(self.cipher.decrypt(raw))
        except FileNotFoundError:
            return None
        except (OSError, InvalidToken, ValueError, TypeError) as error:
            raise StoreUnavailable from error

    def write(self, path, value):
        temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
        try:
            payload = self.cipher.encrypt(json.dumps(value, ensure_ascii=True).encode())
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as target:
                target.write(payload)
                target.flush()
                os.fsync(target.fileno())
            os.replace(temporary, path)
        except OSError as error:
            raise StoreUnavailable from error
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def credential(self, login):
        return self.read(self.directory / "credentials" / (login_key(login) + ".enc"))

    def write_new(self, path, value):
        """Create a credential exactly once; never overwrite a concurrent account."""
        temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
        try:
            payload = self.cipher.encrypt(json.dumps(value, ensure_ascii=True).encode())
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as target:
                target.write(payload)
                target.flush()
                os.fsync(target.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError as error:
                raise ValueError("Login already exists; use explicit replacement to reset it") from error
        except OSError as error:
            raise StoreUnavailable from error
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def provision(self, login, user_id, issuer, subject, password, *, replace=False):
        path = self.directory / "credentials" / (login_key(login) + ".enc")
        if len(password) < 12 or len(password) > 128:
            raise ValueError("Use a password of 12–128 characters")
        salt = secrets.token_hex(16)
        record = {"login":normalized_login(login), "user_id":str(user_id), "issuer":issuer, "subject":subject,
                  "salt":salt, "password_hash":password_hash(password,salt), "revision":secrets.token_hex(16)}
        if replace:
            self.write(path, record)
        else:
            self.write_new(path, record)

    def create(self, credential):
        now = int(time.time())
        # Bounded local storage; expired records are pruned on sign-in. Ordinary
        # authenticated reads remain O(1) and do not scan other users' sessions.
        count = 0
        try:
            for path in (self.directory / "sessions").glob("*.enc"):
                if path.stat().st_mtime < now - SESSION_SECONDS:
                    path.unlink(missing_ok=True)
                else:
                    count += 1
            if count >= 10000:
                raise StoreUnavailable
        except OSError as error:
            raise StoreUnavailable from error
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        key = hashlib.sha256(token.encode()).hexdigest()
        record = {"token_hash":key, "login_key":login_key(credential["login"]), "user_id":credential["user_id"],
                  "issuer":credential["issuer"], "subject":credential["subject"], "credential_revision":credential["revision"],
                  "csrf":csrf, "created_at":now, "expires_at":now + SESSION_SECONDS}
        self.write(self.directory / "sessions" / (key + ".enc"), record)
        return token, record

    def load(self, token):
        if not token or not TOKEN.fullmatch(token):
            return None
        key = hashlib.sha256(token.encode()).hexdigest()
        record = self.read(self.directory / "sessions" / (key + ".enc"))
        if not record:
            return None
        try:
            valid = (hmac.compare_digest(record["token_hash"],key)
                     and record["created_at"] <= time.time() < record["expires_at"]
                     and record["expires_at"] - record["created_at"] == SESSION_SECONDS)
            credential = self.read(self.directory / "credentials" / (record["login_key"] + ".enc"))
            valid = valid and credential is not None and all(
                record[field] == credential[credential_field] for field,credential_field in (
                    ("user_id","user_id"),("issuer","issuer"),("subject","subject"),("credential_revision","revision")))
            if valid:
                return record
        except (KeyError, TypeError, ValueError) as error:
            raise StoreUnavailable from error
        self.revoke(token)
        return None

    def revoke(self, token):
        if token and TOKEN.fullmatch(token):
            try:
                (self.directory / "sessions" / (hashlib.sha256(token.encode()).hexdigest() + ".enc")).unlink(missing_ok=True)
            except OSError as error:
                raise StoreUnavailable from error

    @contextmanager
    def throttle_lock(self):
        # OS advisory locks release on process exit and coordinate API workers.
        try:
            with (self.directory / "throttle.lock").open("a+b") as handle:
                if handle.tell() == 0:
                    handle.write(b"0"); handle.flush()
                deadline = time.monotonic() + 2
                while True:
                    try:
                        handle.seek(0)
                        if os.name == "nt":
                            import msvcrt
                            msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
                        else:
                            import fcntl
                            fcntl.flock(handle.fileno(),fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise StoreUnavailable
                        time.sleep(.01)
                try:
                    yield
                finally:
                    handle.seek(0)
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
                    else:
                        import fcntl
                        fcntl.flock(handle.fileno(),fcntl.LOCK_UN)
        except OSError as error:
            raise StoreUnavailable from error

    def attempt(self, login):
        key = login_key(login)
        with self.throttle_lock():
            path = self.directory / "throttle.enc"
            now = time.time()
            buckets = {k:v for k,v in (self.read(path,1048576) or {}).items() if now-v["started_at"] < 300}
            bucket = buckets.get(key,{"started_at":now,"count":0})
            global_bucket = buckets.get("_global",{"started_at":now,"count":0})
            if bucket["count"] >= 5 or global_bucket["count"] >= 200 or (key not in buckets and len(buckets)>=1000):
                return False
            bucket["count"] += 1
            global_bucket["count"] += 1
            buckets[key] = bucket
            buckets["_global"] = global_bucket
            self.write(path,buckets)
            return True

    def accepted(self, login):
        with self.throttle_lock():
            path = self.directory / "throttle.enc"
            buckets = self.read(path,1048576) or {}
            buckets.pop(login_key(login),None)
            self.write(path,buckets)


def allowed_origin(origin):
    configured = [value.strip().rstrip("/") for value in os.getenv("PERSISTGUARD_DASHBOARD_ORIGINS","").split(",") if value.strip()]
    if not configured:
        raise StoreUnavailable
    for value in configured:
        parsed = urlsplit(value)
        if parsed.scheme not in ("https","http") or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise StoreUnavailable
        if insecure_loopback() and parsed.hostname not in ("127.0.0.1","localhost","::1"):
            raise StoreUnavailable
        if parsed.scheme == "http" and (not insecure_loopback() or parsed.hostname not in ("127.0.0.1","localhost","::1")):
            raise StoreUnavailable
    return bool(origin and origin in configured)


def insecure_loopback():
    return os.getenv("PERSISTGUARD_SESSION_INSECURE_LOOPBACK") == "true"
