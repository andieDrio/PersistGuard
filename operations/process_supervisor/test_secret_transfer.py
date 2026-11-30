"""Permanent tests for candidate password transfer."""

import io
import struct
import unittest

from .secret_transfer import (
    MAX_PASSWORD_BYTES,
    MAX_PASSWORD_CHARACTERS,
    SecretTransferError,
    clear_buffer,
    encode_password,
    read_password,
    write_password,
)


class PartialReader(io.BytesIO):

    def read(self, size=-1):
        return super().read(
            min(size, 2) if size >= 0 else 2
        )


class PartialWriter(io.BytesIO):

    def write(self, data):
        return super().write(data[:2])


class FailedWriter(io.BytesIO):

    def write(self, data):
        return 0


class BrokenReader(io.BytesIO):

    def read(self, size=-1):
        raise OSError("synthetic internal error")


class SecretTransferTests(unittest.TestCase):

    def test_secret01_ascii_roundtrip(self):
        stream = io.BytesIO()
        write_password(stream, "fixture-password")
        stream.seek(0)

        self.assertEqual(
            read_password(stream),
            "fixture-password",
        )

    def test_secret02_unicode_roundtrip(self):
        password = "fixture-\u00f1-\u4e2d-\U0001f512"
        stream = io.BytesIO(encode_password(password))

        self.assertEqual(
            read_password(stream),
            password,
        )

    def test_secret03_special_characters(self):
        password = "fixture @:/?#%&=+\n\t"

        self.assertEqual(
            read_password(
                io.BytesIO(encode_password(password))
            ),
            password,
        )

    def test_secret04_empty_rejected(self):
        with self.assertRaises(SecretTransferError):
            encode_password("")

    def test_secret05_invalid_type_rejected(self):
        for value in (None, 123, b"fixture", True):
            with self.subTest(value=value):
                with self.assertRaises(SecretTransferError):
                    encode_password(value)

    def test_secret06_null_rejected(self):
        with self.assertRaises(SecretTransferError):
            encode_password("fixture\x00password")

    def test_secret07_oversized_password_rejected(self):
        with self.assertRaises(SecretTransferError):
            encode_password(
                "x" * (MAX_PASSWORD_CHARACTERS + 1)
            )

    def test_secret08_invalid_unicode_rejected(self):
        with self.assertRaises(SecretTransferError):
            encode_password("\ud800")

    def test_secret09_maximum_payload(self):
        password = (
            "\U0001f512" * MAX_PASSWORD_CHARACTERS
        )

        frame = encode_password(password)

        self.assertEqual(
            len(frame),
            MAX_PASSWORD_BYTES + 4,
        )

        self.assertEqual(
            read_password(io.BytesIO(frame)),
            password,
        )

    def test_secret10_truncated_header_rejected(self):
        with self.assertRaises(SecretTransferError):
            read_password(io.BytesIO(b"\x00\x00"))

    def test_secret11_truncated_payload_rejected(self):
        stream = io.BytesIO(
            struct.pack("!I", 10) + b"abc"
        )

        with self.assertRaises(SecretTransferError):
            read_password(stream)

    def test_secret12_zero_length_rejected(self):
        stream = io.BytesIO(struct.pack("!I", 0))

        with self.assertRaises(SecretTransferError):
            read_password(stream)

    def test_secret13_oversized_frame_rejected(self):
        stream = io.BytesIO(
            struct.pack("!I", MAX_PASSWORD_BYTES + 1)
        )

        with self.assertRaises(SecretTransferError):
            read_password(stream)

    def test_secret14_trailing_payload_rejected(self):
        frame = encode_password("fixture")
        frame.extend(b"unexpected")

        with self.assertRaises(SecretTransferError):
            read_password(io.BytesIO(frame))

    def test_secret15_invalid_utf8_rejected(self):
        stream = io.BytesIO(
            struct.pack("!I", 1) + b"\xff"
        )

        with self.assertRaises(SecretTransferError):
            read_password(stream)

    def test_secret16_partial_reads_supported(self):
        stream = PartialReader(
            encode_password("fixture-password")
        )

        self.assertEqual(
            read_password(stream),
            "fixture-password",
        )

    def test_secret17_partial_writes_supported(self):
        stream = PartialWriter()

        write_password(stream, "fixture-password")
        stream.seek(0)

        self.assertEqual(
            read_password(stream),
            "fixture-password",
        )

    def test_secret18_failed_write_rejected(self):
        with self.assertRaises(SecretTransferError):
            write_password(
                FailedWriter(),
                "fixture-password",
            )

    def test_secret19_mutable_buffer_cleared(self):
        buffer = bytearray(b"fixture")

        clear_buffer(buffer)

        self.assertEqual(
            buffer,
            bytearray(7),
        )

    def test_secret20_error_message_sanitized(self):
        with self.assertRaises(SecretTransferError) as error:
            read_password(BrokenReader())

        self.assertEqual(
            str(error.exception),
            "Password transfer rejected",
        )

        self.assertNotIn(
            "synthetic internal error",
            str(error.exception),
        )


if __name__ == "__main__":
    unittest.main()
