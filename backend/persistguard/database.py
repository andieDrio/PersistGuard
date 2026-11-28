"""Process-local engine ownership. Dispose only after consumers have stopped."""
import atexit
from contextlib import contextmanager
from threading import RLock

from sqlalchemy import Engine, create_engine


class DatabaseLifecycle:
    def __init__(self):
        self._lock = RLock()
        self._engines: dict[str, Engine] = {}
        self._owners = 0

    def engine(self, database_url: str) -> Engine:
        with self._lock:
            if database_url not in self._engines:
                self._engines[database_url] = create_engine(database_url, pool_pre_ping=True)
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
