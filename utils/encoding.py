"""Encoding detection and conversion helpers."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Literal


Encoding = Literal["auto", "text", "hex", "base64", "binary"]


def detect_encoding(value: str) -> str:
    compact = "".join(value.split())
    if not compact:
        return "text"
    if re.fullmatch(r"[01]+", compact) and len(compact) % 8 == 0:
        return "binary"
    if re.fullmatch(r"(0x)?[0-9a-fA-F]+", compact) and len(compact.removeprefix("0x")) % 2 == 0:
        return "hex"
    if len(compact) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        try:
            base64.b64decode(compact, validate=True)
            return "base64"
        except binascii.Error:
            pass
    return "text"


def decode_input(value: str, encoding: Encoding = "auto") -> bytes:
    selected = detect_encoding(value) if encoding == "auto" else encoding
    compact = "".join(value.split())
    if selected == "text":
        return value.encode("utf-8")
    if selected == "hex":
        return bytes.fromhex(compact.removeprefix("0x"))
    if selected == "base64":
        return base64.b64decode(compact, validate=True)
    if selected == "binary":
        if len(compact) % 8 != 0:
            raise ValueError("Binary input length must be a multiple of 8.")
        return bytes(int(compact[i : i + 8], 2) for i in range(0, len(compact), 8))
    raise ValueError(f"Unsupported encoding: {encoding}")


def encode_output(data: bytes, encoding: str = "text") -> str:
    if encoding == "text":
        return data.decode("utf-8", errors="replace")
    if encoding == "hex":
        return data.hex()
    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    if encoding == "binary":
        return "".join(f"{byte:08b}" for byte in data)
    raise ValueError(f"Unsupported output encoding: {encoding}")


def int_to_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError("Cannot convert a negative integer to bytes.")
    length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big")


def bytes_to_int(data: bytes) -> int:
    return int.from_bytes(data, "big")

