# CryptoCTF Toolkit

CryptoCTF Toolkit is a professional Python command-line toolkit for solving common cryptography CTF challenges quickly.

> This toolkit is for educational purposes and authorized CTF environments only.

## Features

- RSA encryption, decryption, factor-based solving, `phi(n)` calculation, modular inverse, and integer/text conversion
- Frequency analysis, English frequency comparison, Caesar shift hints, and optional frequency graphs
- XOR encryption/decryption, single-byte XOR brute force, repeating-key XOR support, English plaintext scoring, Hex/Base64/Binary input handling
- Modular arithmetic helpers for GCD, extended GCD, modular inverse, modular exponentiation, CRT, and primality checks
- Vigenere encryption/decryption, key length estimation, Kasiski examination, and frequency-based key recovery assistance
- Fermat factorization for RSA moduli with close prime factors
- Colored terminal output, optional interactive mode, result saving, and logging

## Project Structure

```text
CryptoCTF Toolkit/
├── main.py
├── requirements.txt
├── README.md
├── rsa/
│   ├── __init__.py
│   └── helper.py
├── xor/
│   ├── __init__.py
│   └── tool.py
├── frequency/
│   ├── __init__.py
│   └── analyzer.py
├── modular/
│   ├── __init__.py
│   └── arithmetic.py
├── vigenere/
│   ├── __init__.py
│   └── cipher.py
├── factorization/
│   ├── __init__.py
│   └── fermat.py
├── utils/
│   ├── __init__.py
│   ├── encoding.py
│   ├── logging_config.py
│   ├── output.py
│   └── textscore.py
└── tests/
    └── test_toolkit.py
```

## Setup

Use Python 3.13.

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

The core CLI works with the Python standard library. `matplotlib` is only required when saving frequency graphs.

## Example Usage

### RSA

```bash
python main.py rsa --compute-key --p 61 --q 53 --e 17
python main.py rsa --encrypt --message 65 --n 3233 --e 17
python main.py rsa --decrypt --ciphertext 2790 --n 3233 --d 2753
python main.py rsa --decrypt --ciphertext 2790 --p 61 --q 53 --e 17
python main.py rsa --text-to-int "flag"
python main.py rsa --int-to-text 1718378855
```

### XOR

```bash
python main.py xor --encrypt --input "hello" --key K --output-encoding hex
python main.py xor --decrypt --input 232e272724 --key K --encoding hex --output-encoding text
python main.py xor --bruteforce --input 1b37373331363f78151b7f2b783431333d78397828372d36 --encoding hex --top 5
python main.py xor --repeat-analysis --input 0b3637272a2b2e633220372d6920292c223769062b2e2f2c3a2b65392f24202d312c3b316901303b2d2c2724653e2a312163262526243b630027242920302d693329282a2b3d263d3d63073c312b202d2269342c3d2b652a2f202831650c2d22252a3621633525222c2737203137650b3637272a2b2e633220372d6920292c223769062b2e2f2c3a2b65392f24202d312c3b31 --encoding hex --key-size 3 --top 1
```

### Frequency Analysis

```bash
python main.py frequency --text "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj" --caesar
python main.py frequency --text "SOME CIPHERTEXT" --compare
python main.py frequency --text "SOME CIPHERTEXT" --graph output/frequency.png
```

### Modular Arithmetic

```bash
python main.py modular --gcd 48 18
python main.py modular --egcd 240 46
python main.py modular --inverse 17 3120
python main.py modular --pow 4 13 497
python main.py modular --crt 2:3 3:5 2:7
python main.py modular --is-prime 101
```

### Vigenere

```bash
python main.py vigenere --encrypt --text "attack at dawn" --key lemon
python main.py vigenere --decrypt --text "lxfopv ef rnhr" --key lemon
python main.py vigenere --solve --text "LXFOPVEFRNHR" --max-key-length 10
python main.py vigenere --solve --text "LXFOPVEFRNHR" --key-length 5
```

### Fermat Factorization

```bash
python main.py fermat --factor --n 5959
python main.py fermat --factor --n 3233 --ciphertext 2790 --e 17
```

### Save Results and Logging

```bash
python main.py xor --bruteforce --input 232e272724 --encoding hex --save output/xor.txt
python main.py rsa --compute-key --p 61 --q 53 --e 17 --log-file output/toolkit.log --verbose
```

### Interactive Mode

```bash
python main.py --interactive
```

## Sample Test Cases

Run:

```bash
python -m unittest discover -s tests
```

Covered examples include:

- RSA textbook encryption/decryption with `p=61`, `q=53`, `e=17`
- Modular inverse and CRT
- Fermat factorization of `5959`
- XOR encrypt/decrypt and single-byte brute force
- Repeating-key XOR Hamming distance and key recovery
- Vigenere encrypt/decrypt
- Caesar shift suggestion

## Security and Ethics

CryptoCTF Toolkit is designed for learning, legal puzzle solving, and authorized CTF environments. Do not use it against systems, data, or communications that you do not own or have explicit permission to test.
