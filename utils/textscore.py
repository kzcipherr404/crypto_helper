"""English plaintext scoring utilities."""

from __future__ import annotations

import math
import string


LETTER_FREQUENCY = {
    "a": 8.167,
    "b": 1.492,
    "c": 2.782,
    "d": 4.253,
    "e": 12.702,
    "f": 2.228,
    "g": 2.015,
    "h": 6.094,
    "i": 6.966,
    "j": 0.153,
    "k": 0.772,
    "l": 4.025,
    "m": 2.406,
    "n": 6.749,
    "o": 7.507,
    "p": 1.929,
    "q": 0.095,
    "r": 5.987,
    "s": 6.327,
    "t": 9.056,
    "u": 2.758,
    "v": 0.978,
    "w": 2.360,
    "x": 0.150,
    "y": 1.974,
    "z": 0.074,
}

COMMON_BIGRAMS = ("th", "he", "in", "er", "an", "re", "on", "at", "en", "nd")
COMMON_TRIGRAMS = ("the", "and", "ing", "ion", "ent", "her", "tha", "nth")
PRINTABLE = set(string.printable)


def score_english_text(data: bytes | str) -> float:
    text = data.decode("utf-8", errors="ignore") if isinstance(data, bytes) else data
    if not text:
        return float("-inf")

    lower = text.lower()
    printable_ratio = sum(char in PRINTABLE for char in text) / len(text)
    letters = [char for char in lower if "a" <= char <= "z"]
    spaces = lower.count(" ")

    score = printable_ratio * 35.0
    score += min(spaces, len(text) * 0.2) * 1.5
    score -= sum(ord(char) < 32 and char not in "\n\r\t" for char in text) * 8.0

    if letters:
        counts = {letter: letters.count(letter) for letter in LETTER_FREQUENCY}
        total = len(letters)
        chi_square = 0.0
        for letter, expected_percent in LETTER_FREQUENCY.items():
            expected = expected_percent * total / 100
            observed = counts[letter]
            if expected > 0:
                chi_square += (observed - expected) ** 2 / expected
        score -= math.sqrt(chi_square)

    score += sum(lower.count(bigram) for bigram in COMMON_BIGRAMS) * 2.5
    score += sum(lower.count(trigram) for trigram in COMMON_TRIGRAMS) * 4.0
    return score

