"""Command-line entry point for CryptoCTF Toolkit."""

from __future__ import annotations

import argparse
import sys

from factorization import fermat_factorization
from frequency.analyzer import analyze_frequency, compare_english_frequency, save_frequency_graph, suggest_caesar_shift
from modular import chinese_remainder_theorem, extended_gcd, gcd, is_prime, mod_exp, mod_inverse
from rsa import ascii_to_integer, compute_private_key, integer_to_ascii, rsa_decrypt, rsa_encrypt, solve_with_factors
from utils.encoding import decode_input, encode_output
from utils.logging_config import configure_logging
from utils.output import print_banner, print_error, print_info, print_success, save_result
from vigenere.cipher import estimate_key_length, kasiski_examination, recover_key_by_frequency, solve_vigenere, vigenere_decrypt, vigenere_encrypt
from xor import break_repeating_key_xor, brute_force_single_byte_xor, estimate_repeating_key_xor_key_sizes, xor_decrypt, xor_encrypt


def positive_int(value: str) -> int:
    base = 16 if value.lower().startswith("0x") else 10
    number = int(value, base)
    if number < 0:
        raise argparse.ArgumentTypeError("Value must be non-negative.")
    return number


def add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--save", help="Save command result to a file.")
    parser.add_argument("--log-file", help="Write logs to a file.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logs.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="CryptoCTF Toolkit",
        description="Professional command-line helpers for legal cryptography CTF challenges.",
    )
    parser.add_argument("--interactive", action="store_true", help="Start menu-driven interactive mode.")
    add_common_flags(parser)
    subparsers = parser.add_subparsers(dest="command")

    rsa_parser = subparsers.add_parser("rsa", help="RSA encryption, decryption, and factor-based solving.")
    rsa_parser.add_argument("--encrypt", action="store_true")
    rsa_parser.add_argument("--decrypt", action="store_true")
    rsa_parser.add_argument("--compute-key", action="store_true")
    rsa_parser.add_argument("--message", help="Plaintext message or integer.")
    rsa_parser.add_argument("--ciphertext", type=positive_int)
    rsa_parser.add_argument("--n", type=positive_int)
    rsa_parser.add_argument("--e", type=positive_int, default=65537)
    rsa_parser.add_argument("--d", type=positive_int)
    rsa_parser.add_argument("--p", type=positive_int)
    rsa_parser.add_argument("--q", type=positive_int)
    rsa_parser.add_argument("--int-to-text", type=positive_int)
    rsa_parser.add_argument("--text-to-int")
    add_common_flags(rsa_parser)

    xor_parser = subparsers.add_parser("xor", help="XOR encrypt/decrypt and single-byte brute force.")
    xor_parser.add_argument("--encrypt", action="store_true")
    xor_parser.add_argument("--decrypt", action="store_true")
    xor_parser.add_argument("--bruteforce", action="store_true")
    xor_parser.add_argument("--repeat-analysis", action="store_true", help="Estimate and crack repeating-key XOR.")
    xor_parser.add_argument("--input", required=False)
    xor_parser.add_argument("--key")
    xor_parser.add_argument("--key-size", type=int)
    xor_parser.add_argument("--encoding", default="auto", choices=["auto", "text", "hex", "base64", "binary"])
    xor_parser.add_argument("--output-encoding", default="hex", choices=["text", "hex", "base64", "binary"])
    xor_parser.add_argument("--top", type=int, default=10)
    add_common_flags(xor_parser)

    freq_parser = subparsers.add_parser("frequency", help="Frequency analysis and Caesar assistance.")
    freq_parser.add_argument("--text", required=False)
    freq_parser.add_argument("--compare", action="store_true")
    freq_parser.add_argument("--caesar", action="store_true")
    freq_parser.add_argument("--graph", help="Save a frequency graph image.")
    freq_parser.add_argument("--top", type=int, default=5)
    add_common_flags(freq_parser)

    modular_parser = subparsers.add_parser("modular", help="GCD, inverse, exponentiation, CRT, and primality.")
    modular_parser.add_argument("--gcd", nargs=2, type=positive_int, metavar=("A", "B"))
    modular_parser.add_argument("--egcd", nargs=2, type=int, metavar=("A", "B"))
    modular_parser.add_argument("--inverse", nargs=2, type=positive_int, metavar=("A", "M"))
    modular_parser.add_argument("--pow", nargs=3, type=int, metavar=("BASE", "EXP", "MOD"))
    modular_parser.add_argument("--crt", nargs="+", help="Pairs as remainder:modulus, e.g. 2:3 3:5 2:7")
    modular_parser.add_argument("--is-prime", type=positive_int)
    add_common_flags(modular_parser)

    vig_parser = subparsers.add_parser("vigenere", help="Vigenere encrypt/decrypt and solving assistance.")
    vig_parser.add_argument("--encrypt", action="store_true")
    vig_parser.add_argument("--decrypt", action="store_true")
    vig_parser.add_argument("--solve", action="store_true")
    vig_parser.add_argument("--text", required=False)
    vig_parser.add_argument("--key")
    vig_parser.add_argument("--key-length", type=int)
    vig_parser.add_argument("--max-key-length", type=int, default=20)
    add_common_flags(vig_parser)

    fermat_parser = subparsers.add_parser("fermat", help="Fermat factorization for close RSA factors.")
    fermat_parser.add_argument("--factor", action="store_true")
    fermat_parser.add_argument("--n", type=positive_int, required=False)
    fermat_parser.add_argument("--ciphertext", type=positive_int)
    fermat_parser.add_argument("--e", type=positive_int, default=65537)
    fermat_parser.add_argument("--max-iterations", type=int, default=1_000_000)
    add_common_flags(fermat_parser)

    return parser


def require_text(value: str | None, prompt: str) -> str:
    if value is not None:
        return value
    return input(prompt)


def handle_rsa(args: argparse.Namespace) -> str:
    if args.int_to_text is not None:
        return integer_to_ascii(args.int_to_text)
    if args.text_to_int is not None:
        return str(ascii_to_integer(args.text_to_int))
    if args.compute_key:
        if args.p is None or args.q is None or args.e is None:
            raise ValueError("--compute-key requires --p, --q, and --e.")
        key = compute_private_key(args.p, args.q, args.e)
        return f"n={key.n}\nphi={key.phi}\ne={key.e}\nd={key.d}"
    if args.encrypt:
        if args.n is None or args.e is None:
            raise ValueError("--encrypt requires --n and --e.")
        message = require_text(args.message, "Message: ")
        try:
            message_value: int | str = int(message, 0)
        except ValueError:
            message_value = message
        return str(rsa_encrypt(message_value, args.e, args.n))
    if args.decrypt:
        if args.ciphertext is None:
            raise ValueError("--decrypt requires --ciphertext.")
        if args.p is not None and args.q is not None:
            plaintext_int, plaintext, key = solve_with_factors(args.ciphertext, args.p, args.q, args.e)
            return f"d={key.d}\nplaintext_int={plaintext_int}\nplaintext={plaintext}"
        if args.n is None or args.d is None:
            raise ValueError("--decrypt requires either --p/--q/--e or --n/--d.")
        plaintext_int = rsa_decrypt(args.ciphertext, args.d, args.n)
        return f"plaintext_int={plaintext_int}\nplaintext={integer_to_ascii(plaintext_int)}"
    raise ValueError("Choose an RSA action: --encrypt, --decrypt, --compute-key, --int-to-text, or --text-to-int.")


def handle_xor(args: argparse.Namespace) -> str:
    data = require_text(args.input, "Input: ")
    if args.bruteforce:
        candidates = brute_force_single_byte_xor(data, encoding=args.encoding, top=args.top)
        return "\n".join(
            f"key=0x{candidate.key:02x} score={candidate.score:.2f} plaintext={candidate.plaintext.decode('utf-8', errors='replace')}"
            for candidate in candidates
        )
    if args.repeat_analysis:
        lines = ["Repeating-key XOR key-size estimates:"]
        estimates = estimate_repeating_key_xor_key_sizes(data, encoding=args.encoding, top=args.top)
        lines.extend(f"key_size={size} normalized_distance={distance:.3f}" for size, distance in estimates)
        lines.append("\nRecovered key candidates:")
        candidates = break_repeating_key_xor(data, encoding=args.encoding, key_size=args.key_size, top_key_sizes=min(args.top, 8))
        lines.extend(
            "key_size={0.key_size} score={0.score:.2f} key={1} plaintext={2}".format(
                candidate,
                candidate.key.decode("utf-8", errors="replace"),
                candidate.plaintext.decode("utf-8", errors="replace")[:250],
            )
            for candidate in candidates[: args.top]
        )
        return "\n".join(lines)
    if args.encrypt or args.decrypt:
        if args.key is None:
            raise ValueError("XOR encryption/decryption requires --key.")
        raw = decode_input(data, args.encoding) if args.decrypt else data.encode("utf-8")
        result = xor_decrypt(raw, args.key, encoding="text") if args.decrypt else xor_encrypt(raw, args.key)
        return encode_output(result, args.output_encoding)
    raise ValueError("Choose an XOR action: --encrypt, --decrypt, --bruteforce, or --repeat-analysis.")


def handle_frequency(args: argparse.Namespace) -> str:
    text = require_text(args.text, "Text: ")
    frequencies = analyze_frequency(text)
    lines = [f"{char}: {value:.2f}%" for char, value in frequencies.items()]
    if args.compare:
        lines.append("\nDelta from English frequency:")
        lines.extend(f"{char}: {delta:+.2f}%" for char, delta in compare_english_frequency(text).items())
    if args.caesar:
        lines.append("\nLikely Caesar shifts:")
        lines.extend(f"shift={shift} score={score:.2f} text={candidate}" for shift, candidate, score in suggest_caesar_shift(text, args.top))
    if args.graph:
        save_frequency_graph(frequencies, args.graph)
        lines.append(f"\nGraph saved to {args.graph}")
    return "\n".join(lines)


def handle_modular(args: argparse.Namespace) -> str:
    if args.gcd:
        return str(gcd(args.gcd[0], args.gcd[1]))
    if args.egcd:
        divisor, x, y = extended_gcd(args.egcd[0], args.egcd[1])
        return f"gcd={divisor}\nx={x}\ny={y}"
    if args.inverse:
        return str(mod_inverse(args.inverse[0], args.inverse[1]))
    if args.pow:
        return str(mod_exp(args.pow[0], args.pow[1], args.pow[2]))
    if args.crt:
        remainders: list[int] = []
        moduli: list[int] = []
        for pair in args.crt:
            remainder, modulus = pair.split(":", maxsplit=1)
            remainders.append(int(remainder, 0))
            moduli.append(int(modulus, 0))
        return str(chinese_remainder_theorem(remainders, moduli))
    if args.is_prime is not None:
        return str(is_prime(args.is_prime))
    raise ValueError("Choose a modular action.")


def handle_vigenere(args: argparse.Namespace) -> str:
    text = require_text(args.text, "Text: ")
    if args.encrypt:
        if not args.key:
            raise ValueError("--encrypt requires --key.")
        return vigenere_encrypt(text, args.key)
    if args.decrypt:
        if not args.key:
            raise ValueError("--decrypt requires --key.")
        return vigenere_decrypt(text, args.key)
    if args.solve:
        lines = ["Key length estimates:"]
        lines.extend(f"{length}: IC={ic:.4f}" for length, ic in estimate_key_length(text, args.max_key_length)[:10])
        kasiski = kasiski_examination(text)
        if kasiski:
            lines.append("\nKasiski factor candidates:")
            lines.extend(f"{factor}: {count}" for factor, count in list(kasiski.items())[:10])
        if args.key_length:
            key = recover_key_by_frequency(text, args.key_length)
            lines.append(f"\nRecovered key guess: {key}")
            lines.append(vigenere_decrypt(text, key))
        else:
            lines.append("\nPlaintext guesses:")
            lines.extend(f"key={key} score={score:.2f} text={plain[:250]}" for key, plain, score in solve_vigenere(text, args.max_key_length))
        return "\n".join(lines)
    raise ValueError("Choose a Vigenere action: --encrypt, --decrypt, or --solve.")


def handle_fermat(args: argparse.Namespace) -> str:
    if not args.factor or args.n is None:
        raise ValueError("Fermat mode requires --factor and --n.")
    p, q = fermat_factorization(args.n, max_iterations=args.max_iterations)
    lines = [f"p={p}", f"q={q}"]
    if args.ciphertext is not None:
        plaintext_int, plaintext, key = solve_with_factors(args.ciphertext, p, q, args.e)
        lines.extend([f"d={key.d}", f"plaintext_int={plaintext_int}", f"plaintext={plaintext}"])
    return "\n".join(lines)


def interactive_mode() -> int:
    print_banner()
    print_info("Interactive mode")
    menu = {
        "1": ("RSA factor decrypt", "rsa --decrypt --p {p} --q {q} --e {e} --ciphertext {c}"),
        "2": ("Single-byte XOR brute force", "xor --bruteforce --input {data}"),
        "3": ("Frequency Caesar hints", "frequency --caesar --text {text}"),
        "4": ("Fermat factorization", "fermat --factor --n {n}"),
        "5": ("Exit", ""),
    }
    for key, (label, _) in menu.items():
        print(f"{key}. {label}")
    choice = input("Select: ").strip()
    if choice == "5":
        return 0
    print_info("For full workflows, use the command examples in README.md.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.log_file, args.verbose)

    if args.interactive or args.command is None:
        return interactive_mode()

    handlers = {
        "rsa": handle_rsa,
        "xor": handle_xor,
        "frequency": handle_frequency,
        "modular": handle_modular,
        "vigenere": handle_vigenere,
        "fermat": handle_fermat,
    }

    try:
        print_banner()
        result = handlers[args.command](args)
        print(result)
        save_result(args.save, result)
        return 0
    except Exception as exc:
        print_error(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
