"""Process-local engine ownership. Dispose only after consumers have stopped."""
import atexit
from contextlib import contextmanager
from dataclasses import dataclass
import os
from threading import RLock

from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import make_url


class DatabaseConfigurationError(ValueError):
    pass


def bounded_integer(name, default, minimum, maximum):
    value = os.getenv(name, str(default))
    if len(value) > 6 or not value.isascii() or not value.isdecimal() or not minimum <= int(value) <= maximum:
        raise DatabaseConfigurationError("Invalid resilience configuration: " + name)
    return int(value)


@dataclass(frozen=True)
class DatabaseDeadlines:
    connect_seconds: int = 5
    pool_seconds: int = 5
    lock_ms: int = 5000
    statement_ms: int = 15000

    @classmethod
    def configured(cls):
        result = cls(
            bounded_integer("PERSISTGUARD_DB_CONNECT_SECONDS", 5, 2, 30),
            bounded_integer("PERSISTGUARD_DB_POOL_SECONDS", 5, 1, 30),
            bounded_integer("PERSISTGUARD_DB_LOCK_MS", 5000, 50, 30000),
            bounded_integer("PERSISTGUARD_DB_STATEMENT_MS", 15000, 100, 120000),
        )
        if result.lock_ms >= result.statement_ms:
            raise DatabaseConfigurationError("Database lock deadline must be below statement deadline")
        return result

    def engine_options(self, existing_options=""):
        return {"pool_timeout": self.pool_seconds, "connect_args": {
            "connect_timeout": self.connect_seconds,
            "options": f"{existing_options} -c lock_timeout={self.lock_ms} -c statement_timeout={self.statement_ms}".strip(),
        }}


class DatabaseLifecycle:
    def __init__(self):
        self._lock = RLock()
        self._engines: dict[str, Engine] = {}
        self._owners = 0

    def engine(self, database_url: str) -> Engine:
        with self._lock:
            if database_url not in self._engines:
                # Preserve generic SQLite lifecycle fixtures. Runtime PostgreSQL
                # deadlines are connection-local, never ALTER ROLE/DATABASE.
                options = {}
                if str(database_url).startswith("postgresql"):
                    existing = make_url(database_url).query.get("options", "")
                    if not isinstance(existing, str):
                        raise DatabaseConfigurationError("Database options must be a single value")
                    options = DatabaseDeadlines.configured().engine_options(existing)
                self._engines[database_url] = create_engine(database_url, pool_pre_ping=True, **options)
            return self._engines[database_url]

    def dispose(self) -> None:
        """Call only at a quiescent boundary, never during active work."""
        with self._lock:
            if self._owners:
                raise RuntimeError("Database lifecycle still has active owners")
            for url, engine in list(self._engines.items()):
                engine.dispose()
                del self._engines[url]

    @contextmanager
    def lifespan(self):
        with self._lock:
            self._owners += 1
        try:
            yield
        finally:
            with self._lock:
                self._owners -= 1
                if not self._owners:
                    self.dispose()


database_lifecycle = DatabaseLifecycle()
identity_engine = database_lifecycle.engine


def dispose_database_engines():
    database_lifecycle.dispose()


# Fallback for command-line consumers and clients that do not run ASGI lifespan.
atexit.register(dispose_database_engines)
