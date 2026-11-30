"""Bounded binary password transfer for candidate child processes."""

import struct

MAX_PASSWORD_CHARACTERS = 4096
MAX_PASSWORD_BYTES = MAX_PASSWORD_CHARACTERS * 4
HEADER_SIZE = 4


class SecretTransferError(ValueError):
    """Sanitized password-transfer failure."""


def validate_password(password):
    if (
        not isinstance(password, str)
        or not password
        or "\x00" in password
        or len(password) > MAX_PASSWORD_CHARACTERS
    ):
        raise SecretTransferError("Invalid password payload")


def encode_password(password):
    validate_password(password)

    try:
        payload = password.encode("utf-8", errors="strict")
    except UnicodeError:
        raise SecretTransferError(
            "Invalid password encoding"
        ) from None

    if not 1 <= len(payload) <= MAX_PASSWORD_BYTES:
        raise SecretTransferError("Invalid password size")

    return bytearray(
        struct.pack("!I", len(payload)) + payload
    )


def clear_buffer(buffer):
    if not isinstance(buffer, bytearray):
        raise SecretTransferError("Mutable buffer required")

    for index in range(len(buffer)):
        buffer[index] = 0


def read_exact(stream, size):
    result = bytearray()

    try:
        while len(result) < size:
            remaining = size - len(result)

            chunk = stream.read(remaining)

            if (
                not isinstance(chunk, bytes)
                or not chunk
                or len(chunk) > remaining
            ):
                raise SecretTransferError(
                    "Incomplete password payload"
                )

            result.extend(chunk)

        return result

    except BaseException:
        clear_buffer(result)
        raise


def write_password(stream, password):
    frame = encode_password(password)

    try:
        offset = 0

        while offset < len(frame):
            written = stream.write(
                memoryview(frame)[offset:]
            )

            if (
                type(written) is not int
                or written <= 0
                or written > len(frame) - offset
            ):
                raise SecretTransferError(
                    "Password transfer incomplete"
                )

            offset += written

        stream.flush()

    except Exception:
        raise SecretTransferError(
            "Password transfer failed"
        ) from None

    finally:
        clear_buffer(frame)


def read_password(stream):
    header = bytearray()
    payload = bytearray()

    try:
        header = read_exact(stream, HEADER_SIZE)
        size = struct.unpack("!I", header)[0]

        if not 1 <= size <= MAX_PASSWORD_BYTES:
            raise SecretTransferError(
                "Invalid password payload size"
            )

        payload = read_exact(stream, size)

        if stream.read(1) != b"":
            raise SecretTransferError(
                "Unexpected trailing payload"
            )

        password = payload.decode(
            "utf-8",
            errors="strict",
        )

        validate_password(password)

        return password

    except Exception:
        raise SecretTransferError(
            "Password transfer rejected"
        ) from None

    finally:
        clear_buffer(header)
        clear_buffer(payload)
