"""Permanent Windows listener ownership tests."""

import os
import socket
import struct
import unittest

from unittest.mock import Mock

from .listener_ownership import (
    Listener,
    ListenerOwnershipError,
    listener_matches,
    owned_listener_ready,
    parse_listener_table,
    windows_ipv4_listeners,
)


def fixture_table(
    address="127.0.0.1",
    port=18081,
    pid=1234,
    state=2,
):
    address_value = struct.unpack(
        "<I",
        socket.inet_aton(address),
    )[0]

    return struct.pack(
        "<7I",
        1,
        state,
        address_value,
        socket.htons(port),
        0,
        0,
        pid,
    )


class ListenerOwnershipTests(unittest.TestCase):

    def setUp(self):
        self.port = 18081
        self.pid = 1234

        self.listener = Listener(
            "127.0.0.1",
            self.port,
            self.pid,
        )

        self.process = Mock()
        self.process.pid = self.pid
        self.process.poll.return_value = None

        self.probe = Mock(return_value=True)

    def matches(self, listeners):
        return listener_matches(
            listeners,
            expected_pid=self.pid,
            port=self.port,
        )

    def ready(self, query):
        return owned_listener_ready(
            self.process,
            self.probe,
            port=self.port,
            listener_query=query,
        )

    def test_pid01_native_row_decoding(self):
        self.assertEqual(
            parse_listener_table(fixture_table()),
            (self.listener,),
        )

    def test_pid02_empty_table(self):
        self.assertEqual(
            parse_listener_table(
                struct.pack("<I", 0)
            ),
            (),
        )

    def test_pid03_truncated_header(self):
        with self.assertRaises(ListenerOwnershipError):
            parse_listener_table(b"\x00")

    def test_pid04_truncated_row(self):
        with self.assertRaises(ListenerOwnershipError):
            parse_listener_table(
                fixture_table()[:-1]
            )

    def test_pid05_invalid_state(self):
        with self.assertRaises(ListenerOwnershipError):
            parse_listener_table(
                fixture_table(state=5)
            )

    def test_pid06_zero_pid_rejected(self):
        with self.assertRaises(ListenerOwnershipError):
            parse_listener_table(
                fixture_table(pid=0)
            )

    def test_pid07_exact_owner_accepted(self):
        self.assertTrue(
            self.matches([self.listener])
        )

    def test_pid08_wrong_owner_rejected(self):
        self.assertFalse(
            self.matches([
                Listener(
                    "127.0.0.1",
                    self.port,
                    9999,
                )
            ])
        )

    def test_pid09_wildcard_rejected(self):
        self.assertFalse(
            self.matches([
                Listener(
                    "0.0.0.0",
                    self.port,
                    self.pid,
                )
            ])
        )

    def test_pid10_wrong_address_rejected(self):
        self.assertFalse(
            self.matches([
                Listener(
                    "127.0.0.2",
                    self.port,
                    self.pid,
                )
            ])
        )

    def test_pid11_duplicate_listener_rejected(self):
        self.assertFalse(
            self.matches([
                self.listener,
                self.listener,
            ])
        )

    def test_pid12_missing_listener_rejected(self):
        self.assertFalse(self.matches([]))

    def test_pid13_unrelated_port_ignored(self):
        self.assertTrue(
            self.matches([
                self.listener,
                Listener(
                    "127.0.0.1",
                    5432,
                    9999,
                ),
            ])
        )

    def test_pid14_invalid_pid_rejected(self):
        for pid in (True, 0, -1, "1234"):
            self.assertFalse(
                listener_matches(
                    [self.listener],
                    expected_pid=pid,
                    port=self.port,
                )
            )

    def test_pid15_invalid_port_rejected(self):
        for port in (True, 0, -1, 65536, "18081"):
            self.assertFalse(
                listener_matches(
                    [self.listener],
                    expected_pid=self.pid,
                    port=port,
                )
            )

    def test_pid16_ready_owned_process(self):
        query = Mock(
            return_value=[self.listener]
        )

        self.assertTrue(self.ready(query))
        self.assertEqual(query.call_count, 2)

    def test_pid17_foreign_listener_not_probed(self):
        self.assertFalse(
            self.ready(lambda: [])
        )

        self.probe.assert_not_called()

    def test_pid18_owner_changes_during_probe(self):
        query = Mock(side_effect=[
            [self.listener],
            [
                Listener(
                    "127.0.0.1",
                    self.port,
                    9999,
                )
            ],
        ])

        self.assertFalse(self.ready(query))

    def test_pid19_process_exits_during_probe(self):
        self.process.poll.side_effect = [
            None,
            0,
        ]

        self.assertFalse(
            self.ready(lambda: [self.listener])
        )

    def test_pid20_native_error_fails_closed(self):
        query = Mock(
            side_effect=OSError("fixture")
        )

        self.assertFalse(self.ready(query))

    def test_pid21_unready_response_rejected(self):
        self.probe.return_value = False

        self.assertFalse(
            self.ready(lambda: [self.listener])
        )

    def test_pid22_exited_process_not_probed(self):
        self.process.poll.return_value = 0

        query = Mock()

        self.assertFalse(self.ready(query))
        query.assert_not_called()
        self.probe.assert_not_called()

    def test_pid23_actual_windows_listener(self):
        self.assertEqual(os.name, "nt")

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as listener:

            listener.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_EXCLUSIVEADDRUSE,
                1,
            )

            listener.bind(("127.0.0.1", 0))
            listener.listen(1)

            port = listener.getsockname()[1]

            self.assertTrue(
                listener_matches(
                    windows_ipv4_listeners(),
                    expected_pid=os.getpid(),
                    port=port,
                )
            )

    def test_pid24_actual_wrong_owner_rejected(self):
        self.assertEqual(os.name, "nt")

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as listener:

            listener.bind(("127.0.0.1", 0))
            listener.listen(1)

            self.assertFalse(
                listener_matches(
                    windows_ipv4_listeners(),
                    expected_pid=os.getpid() + 1,
                    port=listener.getsockname()[1],
                )
            )


if __name__ == "__main__":
    unittest.main()
