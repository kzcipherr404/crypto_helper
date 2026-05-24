"""XOR encryption, decryption, and brute-force helpers."""

from __future__ import annotations

from dataclasses import dataclass

from utils.encoding import decode_input
from utils.textscore import score_english_text


@dataclass(frozen=True)
class XorCandidate:
    key: int
    plaintext: bytes
    score: float


@dataclass(frozen=True)
class RepeatingXorCandidate:
    key: bytes
    plaintext: bytes
    score: float
    key_size: int


def _normalize_key(key: bytes | str | int) -> bytes:
    if isinstance(key, int):
        if not 0 <= key <= 255:
            raise ValueError("Integer XOR key must be in byte range 0..255.")
        return bytes([key])
    if isinstance(key, str):
        return key.encode("utf-8")
    if not key:
        raise ValueError("XOR key must not be empty.")
    return key


def xor_encrypt(data: bytes | str, key: bytes | str | int) -> bytes:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    key_bytes = _normalize_key(key)
    return bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(raw))


def xor_decrypt(data: bytes | str, key: bytes | str | int, encoding: str = "auto") -> bytes:
    raw = decode_input(data, encoding) if isinstance(data, str) else data
    return xor_encrypt(raw, key)


def repeating_key_xor(data: bytes | str, key: bytes | str) -> bytes:
    return xor_encrypt(data, key)


def brute_force_single_byte_xor(data: bytes | str, encoding: str = "auto", top: int = 10) -> list[XorCandidate]:
    raw = decode_input(data, encoding) if isinstance(data, str) else data
    candidates = [
        XorCandidate(key=key, plaintext=xor_encrypt(raw, key), score=score_english_text(xor_encrypt(raw, key)))
        for key in range(256)
    ]
    return sorted(candidates, key=lambda candidate: candidate.score, reverse=True)[:top]


def hamming_distance(left: bytes, right: bytes) -> int:
    if len(left) != len(right):
        raise ValueError("Hamming distance requires equal-length byte strings.")
    return sum((a ^ b).bit_count() for a, b in zip(left, right, strict=True))


def estimate_repeating_key_xor_key_sizes(
    data: bytes | str,
    encoding: str = "auto",
    min_key_size: int = 2,
    max_key_size: int = 40,
    top: int = 5,
) -> list[tuple[int, float]]:
    raw = decode_input(data, encoding) if isinstance(data, str) else data
    scores: list[tuple[int, float]] = []
    for key_size in range(min_key_size, max_key_size + 1):
        chunks = [raw[index : index + key_size] for index in range(0, key_size * 8, key_size)]
        chunks = [chunk for chunk in chunks if len(chunk) == key_size]
        if len(chunks) < 2:
            continue
        distances = [
            hamming_distance(chunks[index], chunks[index + 1]) / key_size
            for index in range(len(chunks) - 1)
        ]
        scores.append((key_size, sum(distances) / len(distances)))
    return sorted(scores, key=lambda item: item[1])[:top]


def break_repeating_key_xor(
    data: bytes | str,
    encoding: str = "auto",
    key_size: int | None = None,
    top_key_sizes: int = 5,
) -> list[RepeatingXorCandidate]:
    raw = decode_input(data, encoding) if isinstance(data, str) else data
    key_sizes = [key_size] if key_size else [
        size for size, _ in estimate_repeating_key_xor_key_sizes(raw, encoding="text", top=top_key_sizes)
    ]
    candidates: list[RepeatingXorCandidate] = []
    for size in key_sizes:
        key = bytearray()
        for offset in range(size):
            column = bytes(raw[index] for index in range(offset, len(raw), size))
            key.append(brute_force_single_byte_xor(column, top=1)[0].key)
        key_bytes = bytes(key)
        plaintext = xor_encrypt(raw, key_bytes)
        candidates.append(
            RepeatingXorCandidate(
                key=key_bytes,
                plaintext=plaintext,
                score=score_english_text(plaintext),
                key_size=size,
            )
        )
    return sorted(candidates, key=lambda candidate: candidate.score, reverse=True)
