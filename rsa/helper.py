"""RSA challenge helpers for CTF use."""

from __future__ import annotations

from dataclasses import dataclass

from modular import gcd, mod_exp, mod_inverse
from utils.encoding import bytes_to_int, int_to_bytes


@dataclass(frozen=True)
class RSAKeyMaterial:
    n: int
    phi: int
    e: int
    d: int
    p: int
    q: int


def ascii_to_integer(text: str) -> int:
    return bytes_to_int(text.encode("utf-8"))


def integer_to_ascii(value: int) -> str:
    return int_to_bytes(value).decode("utf-8", errors="replace")


def calculate_phi(p: int, q: int) -> int:
    if p <= 1 or q <= 1:
        raise ValueError("p and q must be prime-like integers greater than 1.")
    return (p - 1) * (q - 1)


def compute_private_key(p: int, q: int, e: int) -> RSAKeyMaterial:
    n = p * q
    phi = calculate_phi(p, q)
    if gcd(e, phi) != 1:
        raise ValueError("e must be coprime with phi(n).")
    d = mod_inverse(e, phi)
    return RSAKeyMaterial(n=n, phi=phi, e=e, d=d, p=p, q=q)


def rsa_encrypt(message: int | str, e: int, n: int) -> int:
    message_int = ascii_to_integer(message) if isinstance(message, str) else message
    if not 0 <= message_int < n:
        raise ValueError("Message integer must satisfy 0 <= m < n.")
    return mod_exp(message_int, e, n)


def rsa_decrypt(ciphertext: int, d: int, n: int) -> int:
    if not 0 <= ciphertext < n:
        raise ValueError("Ciphertext integer must satisfy 0 <= c < n.")
    return mod_exp(ciphertext, d, n)


def solve_with_factors(ciphertext: int, p: int, q: int, e: int) -> tuple[int, str, RSAKeyMaterial]:
    key = compute_private_key(p, q, e)
    plaintext_int = rsa_decrypt(ciphertext, key.d, key.n)
    return plaintext_int, integer_to_ascii(plaintext_int), key

