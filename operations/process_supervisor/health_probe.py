"""Loopback HTTP readiness probe for candidate supervision."""

import http.client
import ipaddress
import json
import math
import threading


class HttpReadinessProbe:
    MAX_BODY_BYTES = 4096

    def __init__(
        self,
        host,
        port,
        *,
        timeout=1.0,
    ):
        if not isinstance(host, str):
            raise ValueError(
                "Explicit loopback address required"
            )

        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError(
                "Explicit loopback address required"
            ) from None

        if not address.is_loopback:
            raise ValueError(
                "Only loopback health probes are permitted"
            )

        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid health probe port")

        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or not 0.1 <= timeout <= 2.0
        ):
            raise ValueError("Invalid health probe timeout")

        self.host = str(address)
        self.port = port
        self.timeout = float(timeout)

        self._guard = threading.Lock()
        self._pending = None

    def _request(self):
        connection = http.client.HTTPConnection(
            self.host,
            self.port,
            timeout=self.timeout,
        )

        try:
            connection.request(
                "GET",
                "/readyz",
                headers={
                    "Accept": "application/json",
                    "Connection": "close",
                },
            )

            response = connection.getresponse()

            if response.status != 200:
                return False

            body = response.read(
                self.MAX_BODY_BYTES + 1
            )

            if len(body) > self.MAX_BODY_BYTES:
                return False

            data = json.loads(body)

            return (
                isinstance(data, dict)
                and data.get("status") == "ready"
            )

        except Exception:
            return False

        finally:
            connection.close()

    def __call__(self, process):
        if process.poll() is not None:
            return False

        with self._guard:
            if (
                self._pending is not None
                and self._pending.is_alive()
            ):
                return False

            finished = threading.Event()
            result = [False]

            def execute():
                try:
                    result[0] = self._request() is True
                except Exception:
                    result[0] = False
                finally:
                    finished.set()

            worker = threading.Thread(
                target=execute,
                name="supervisor-health-probe",
                daemon=True,
            )

            self._pending = worker
            worker.start()

        if not finished.wait(self.timeout):
            return False

        return (
            result[0]
            and process.poll() is None
        )
