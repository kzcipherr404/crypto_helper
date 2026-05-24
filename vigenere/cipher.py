"""Vigenere encryption, decryption, and solving assistance."""

from __future__ import annotations

from collections import Counter, defaultdict
from math import gcd
import string

from utils.textscore import LETTER_FREQUENCY, score_english_text


def _clean_key(key: str) -> list[int]:
    shifts = [ord(char.lower()) - ord("a") for char in key if char.isalpha()]
    if not shifts:
        raise ValueError("Vigenere key must contain at least one alphabetic character.")
    return shifts


def _shift_char(char: str, shift: int) -> str:
    base = ord("A") if char.isupper() else ord("a")
    return chr((ord(char) - base + shift) % 26 + base)


def vigenere_encrypt(plaintext: str, key: str) -> str:
    shifts = _clean_key(key)
    output = []
    index = 0
    for char in plaintext:
        if char.isalpha():
            output.append(_shift_char(char, shifts[index % len(shifts)]))
            index += 1
        else:
            output.append(char)
    return "".join(output)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    shifts = [-shift for shift in _clean_key(key)]
    output = []
    index = 0
    for char in ciphertext:
        if char.isalpha():
            output.append(_shift_char(char, shifts[index % len(shifts)]))
            index += 1
        else:
            output.append(char)
    return "".join(output)


def _letters_only(text: str) -> str:
    return "".join(char.lower() for char in text if char.isalpha())


def _index_of_coincidence(text: str) -> float:
    letters = _letters_only(text)
    n = len(letters)
    if n <= 1:
        return 0.0
    counts = Counter(letters)
    return sum(count * (count - 1) for count in counts.values()) / (n * (n - 1))


def estimate_key_length(ciphertext: str, max_key_length: int = 20) -> list[tuple[int, float]]:
    letters = _letters_only(ciphertext)
    if not letters:
        return []
    estimates = []
    for key_length in range(1, max_key_length + 1):
        groups = [letters[index::key_length] for index in range(key_length)]
        average_ic = sum(_index_of_coincidence(group) for group in groups) / key_length
        estimates.append((key_length, average_ic))
    return sorted(estimates, key=lambda item: item[1], reverse=True)


def kasiski_examination(ciphertext: str, min_sequence: int = 3, max_sequence: int = 5) -> dict[int, int]:
    letters = _letters_only(ciphertext)
    distances: list[int] = []
    for size in range(min_sequence, max_sequence + 1):
        positions: dict[str, list[int]] = defaultdict(list)
        for index in range(0, len(letters) - size + 1):
            positions[letters[index : index + size]].append(index)
        for indexes in positions.values():
            if len(indexes) > 1:
                distances.extend(indexes[i + 1] - indexes[i] for i in range(len(indexes) - 1))

    factors: Counter[int] = Counter()
    for distance in distances:
        for factor in range(2, min(30, distance) + 1):
            if distance % factor == 0:
                factors[factor] += 1
    if not factors and distances:
        current = distances[0]
        for distance in distances[1:]:
            current = gcd(current, distance)
        if current > 1:
            factors[current] += 1
    return dict(factors.most_common())


def _best_caesar_shift_for_column(column: str) -> int:
    best_shift = 0
    best_score = float("inf")
    for shift in range(26):
        decrypted = "".join(chr((ord(char) - ord("a") - shift) % 26 + ord("a")) for char in column)
        counts = Counter(decrypted)
        total = max(1, len(decrypted))
        chi_square = 0.0
        for letter in string.ascii_lowercase:
            observed = counts[letter]
            expected = LETTER_FREQUENCY[letter] * total / 100
            if expected > 0:
                chi_square += (observed - expected) ** 2 / expected
        if chi_square < best_score:
            best_score = chi_square
            best_shift = shift
    return best_shift


def recover_key_by_frequency(ciphertext: str, key_length: int) -> str:
    if key_length <= 0:
        raise ValueError("Key length must be positive.")
    letters = _letters_only(ciphertext)
    key = []
    for index in range(key_length):
        column = letters[index::key_length]
        key.append(chr(_best_caesar_shift_for_column(column) + ord("a")))
    return "".join(key)


def solve_vigenere(ciphertext: str, max_key_length: int = 20, top: int = 5) -> list[tuple[str, str, float]]:
    guesses = []
    for key_length, _ in estimate_key_length(ciphertext, max_key_length=max_key_length)[:top]:
        key = recover_key_by_frequency(ciphertext, key_length)
        plaintext = vigenere_decrypt(ciphertext, key)
        guesses.append((key, plaintext, score_english_text(plaintext)))
    return sorted(guesses, key=lambda item: item[2], reverse=True)

