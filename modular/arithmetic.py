"""Core modular arithmetic primitives used across the toolkit."""

from __future__ import annotations

import math


def gcd(a: int, b: int) -> int:
    return math.gcd(a, b)


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = abs(a), abs(b)
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    if a < 0:
        old_s = -old_s
    if b < 0:
        old_t = -old_t
    return old_r, old_s, old_t


def mod_inverse(a: int, modulus: int) -> int:
    if modulus <= 0:
        raise ValueError("Modulus must be positive.")
    divisor, x, _ = extended_gcd(a, modulus)
    if divisor != 1:
        raise ValueError(f"{a} has no modular inverse modulo {modulus}.")
    return x % modulus


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    if modulus <= 0:
        raise ValueError("Modulus must be positive.")
    if exponent < 0:
        base = mod_inverse(base, modulus)
        exponent = -exponent
    return pow(base, exponent, modulus)


def chinese_remainder_theorem(remainders: list[int], moduli: list[int]) -> int:
    if len(remainders) != len(moduli):
        raise ValueError("Remainders and moduli must have the same length.")
    if not remainders:
        raise ValueError("At least one congruence is required.")

    total_modulus = 1
    for modulus in moduli:
        if modulus <= 0:
            raise ValueError("All moduli must be positive.")
        total_modulus *= modulus

    for i, left in enumerate(moduli):
        for right in moduli[i + 1 :]:
            if gcd(left, right) != 1:
                raise ValueError("CRT currently requires pairwise coprime moduli.")

    result = 0
    for remainder, modulus in zip(remainders, moduli, strict=True):
        partial = total_modulus // modulus
        result += remainder * partial * mod_inverse(partial, modulus)
    return result % total_modulus


def is_prime(number: int) -> bool:
    if number < 2:
        return False
    if number in (2, 3):
        return True
    if number % 2 == 0 or number % 3 == 0:
        return False
    candidate = 5
    while candidate * candidate <= number:
        if number % candidate == 0 or number % (candidate + 2) == 0:
            return False
        candidate += 6
    return True

