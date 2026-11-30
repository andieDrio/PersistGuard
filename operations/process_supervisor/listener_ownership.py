"""Native Windows IPv4 TCP listener ownership verification."""

import ctypes
import os
import socket
import struct

from ctypes import wintypes
from dataclasses import dataclass


ERROR_INSUFFICIENT_BUFFER = 122
TCP_TABLE_OWNER_PID_LISTENER = 3
TCP_STATE_LISTEN = 2
MAX_TABLE_BYTES = 16 * 1024 * 1024
ROW_SIZE = 24


class ListenerOwnershipError(RuntimeError):
    """Sanitized listener ownership failure."""


@dataclass(frozen=True)
class Listener:
    address: str
    port: int
    pid: int


def parse_listener_table(data):
    if not isinstance(data, (bytes, bytearray)):
        raise ListenerOwnershipError("Invalid TCP table")

    if not 4 <= len(data) <= MAX_TABLE_BYTES:
        raise ListenerOwnershipError("Invalid TCP table size")

    count = struct.unpack_from("<I", data, 0)[0]

    if count > (len(data) - 4) // ROW_SIZE:
        raise ListenerOwnershipError("Incomplete TCP table")

    listeners = []

    for index in range(count):
        offset = 4 + index * ROW_SIZE

        state, address, port, _, _, pid = struct.unpack_from(
            "<6I",
            data,
            offset,
        )

        if state != TCP_STATE_LISTEN:
            raise ListenerOwnershipError(
                "Unexpected TCP state"
            )

        if port > 65535 or pid == 0:
            raise ListenerOwnershipError(
                "Invalid TCP listener identity"
            )

        listeners.append(
            Listener(
                address=socket.inet_ntoa(
                    struct.pack("<I", address)
                ),
                port=socket.ntohs(port),
                pid=pid,
            )
        )

    return tuple(listeners)


def windows_ipv4_listeners():
    if os.name != "nt":
        raise ListenerOwnershipError(
            "Windows platform required"
        )

    try:
        library = ctypes.WinDLL(
            "iphlpapi.dll",
            winmode=0x00000800,
        )

        query = library.GetExtendedTcpTable

        query.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
            wintypes.ULONG,
            ctypes.c_int,
            wintypes.ULONG,
        ]

        query.restype = wintypes.DWORD

        size = wintypes.DWORD(0)

        result = query(
            None,
            ctypes.byref(size),
            False,
            socket.AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )

        if result not in (
            0,
            ERROR_INSUFFICIENT_BUFFER,
        ):
            raise ListenerOwnershipError(
                "TCP table query rejected"
            )

        for _ in range(4):
            if not 4 <= size.value <= MAX_TABLE_BYTES:
                raise ListenerOwnershipError(
                    "TCP table size rejected"
                )

            capacity = size.value
            buffer = ctypes.create_string_buffer(capacity)

            result = query(
                buffer,
                ctypes.byref(size),
                False,
                socket.AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )

            if result == ERROR_INSUFFICIENT_BUFFER:
                continue

            if result != 0 or size.value > capacity:
                raise ListenerOwnershipError(
                    "TCP table query failed"
                )

            return parse_listener_table(
                buffer.raw[:size.value]
            )

        raise ListenerOwnershipError(
            "TCP table changed repeatedly"
        )

    except Exception:
        raise ListenerOwnershipError(
            "Native listener query failed"
        ) from None


def listener_matches(
    listeners,
    *,
    expected_pid,
    port,
):
    if (
        type(expected_pid) is not int
        or expected_pid <= 0
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        return False

    relevant = [
        listener
        for listener in listeners
        if listener.port == port
    ]

    return relevant == [
        Listener(
            address="127.0.0.1",
            port=port,
            pid=expected_pid,
        )
    ]


def owned_listener_ready(
    process,
    readiness_probe,
    *,
    port,
    listener_query=windows_ipv4_listeners,
):
    """Fail closed unless ownership survives the readiness probe."""

    try:
        if process.poll() is not None:
            return False

        pid = process.pid

        if not listener_matches(
            listener_query(),
            expected_pid=pid,
            port=port,
        ):
            return False

        if readiness_probe(process) is not True:
            return False

        if process.poll() is not None:
            return False

        if not listener_matches(
            listener_query(),
            expected_pid=pid,
            port=port,
        ):
            return False

        return process.poll() is None

    except Exception:
        return False
