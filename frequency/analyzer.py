"""Frequency analysis for substitution and Caesar cipher challenges."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import string

from utils.textscore import LETTER_FREQUENCY, score_english_text


def analyze_frequency(text: str, alphabet_only: bool = True) -> dict[str, float]:
    source = text.lower()
    if alphabet_only:
        source = "".join(char for char in source if char in string.ascii_lowercase)
    else:
        source = "".join(char for char in source if not char.isspace())
    total = len(source)
    if total == 0:
        return {}
    counts = Counter(source)
    return dict(sorted(((char, count * 100 / total) for char, count in counts.items()), key=lambda item: item[1], reverse=True))


def compare_english_frequency(text: str) -> dict[str, float]:
    observed = analyze_frequency(text, alphabet_only=True)
    return {
        letter: observed.get(letter, 0.0) - expected
        for letter, expected in LETTER_FREQUENCY.items()
    }


def _caesar_shift(text: str, shift: int) -> str:
    output = []
    for char in text:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            output.append(chr((ord(char) - base - shift) % 26 + base))
        else:
            output.append(char)
    return "".join(output)


def suggest_caesar_shift(text: str, top: int = 5) -> list[tuple[int, str, float]]:
    scored = []
    for shift in range(26):
        candidate = _caesar_shift(text, shift)
        scored.append((shift, candidate, score_english_text(candidate)))
    return sorted(scored, key=lambda item: item[2], reverse=True)[:top]


def save_frequency_graph(frequencies: dict[str, float], output_path: str | Path) -> Path:
    try:
        import matplotlib.pyplot as plt
    except ImportError as exc:
        raise RuntimeError("matplotlib is required for frequency graphs.") from exc

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    labels = list(frequencies.keys())
    values = list(frequencies.values())
    plt.figure(figsize=(10, 5))
    plt.bar(labels, values)
    plt.xlabel("Character")
    plt.ylabel("Frequency (%)")
    plt.title("Character Frequency")
    plt.tight_layout()
    plt.savefig(path)
    plt.close()
    return path

