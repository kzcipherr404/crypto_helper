"""Terminal output helpers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys


DISCLAIMER = "This toolkit is for educational purposes and authorized CTF environments only."


@dataclass(frozen=True)
class Color:
    reset: str = "\033[0m"
    bold: str = "\033[1m"
    red: str = "\033[31m"
    green: str = "\033[32m"
    yellow: str = "\033[33m"
    blue: str = "\033[34m"
    cyan: str = "\033[36m"


COLORS = Color()


def supports_color() -> bool:
    return sys.stdout.isatty()


def colorize(text: str, color: str) -> str:
    if not supports_color():
        return text
    return f"{color}{text}{COLORS.reset}"


def print_banner() -> None:
    title = "CryptoCTF Toolkit"
    print(colorize(f"\n{title}", COLORS.bold + COLORS.cyan))
    print(colorize(DISCLAIMER, COLORS.yellow))


def print_success(message: str) -> None:
    print(colorize(f"[+] {message}", COLORS.green))


def print_error(message: str) -> None:
    print(colorize(f"[!] {message}", COLORS.red), file=sys.stderr)


def print_info(message: str) -> None:
    print(colorize(f"[*] {message}", COLORS.blue))


def save_result(path: str | Path | None, content: str) -> None:
    if not path:
        return
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    print_success(f"Saved result to {output_path}")

