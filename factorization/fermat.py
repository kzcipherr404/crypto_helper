"""Fermat factorization for RSA moduli with close factors."""

from __future__ import annotations

import math


def fermat_factorization(n: int, max_iterations: int = 1_000_000) -> tuple[int, int]:
    if n <= 0:
        raise ValueError("n must be positive.")
    if n % 2 == 0:
        return 2, n // 2

    a = math.isqrt(n)
    if a * a < n:
        a += 1

    for _ in range(max_iterations + 1):
        b_squared = a * a - n
        b = math.isqrt(b_squared)
        if b * b == b_squared:
            p, q = a - b, a + b
            if p * q == n:
                return min(p, q), max(p, q)
        a += 1
    raise ValueError("Fermat factorization failed; factors may not be close enough.")

