<div align="center">
<h1><a href="https://github.com/effjy/entropy/"><img src="titles/entropy-title.svg" height="44" alt="Entropy"></a></h1>
</div>
<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-teal?style=flat-square&labelColor=1a1a1a)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.0-teal?style=flat-square&labelColor=1a1a1a)]()
[![Language](https://img.shields.io/badge/language-C-teal?style=flat-square&labelColor=1a1a1a)]()
[![Platform](https://img.shields.io/badge/platform-Linux-8a2be2?style=flat-square&labelColor=1a1a1a)]()
[![CSPRNG](https://img.shields.io/badge/CSPRNG-getrandom()-teal?style=flat-square&labelColor=1a1a1a)]()
[![Entropy](https://img.shields.io/badge/entropy-naive%20%2F%20real-teal?style=flat-square&labelColor=1a1a1a)]()

</div>

**Password Toolkit** is an interactive, terminal-based password generator and entropy calculator written in C. It combines a cryptographically secure password generator (backed by `getrandom()`) with a multi-factor entropy analyzer that estimates both the theoretical and real-world strength of any password you throw at it.

Built for security-conscious users, developers, and researchers who want mathematically grounded insight into password strength — without relying on opaque online tools.

---

## 🚀 Key Features

- 🔑 **Cryptographically Secure Generator** — Passwords are generated using `getrandom()`, a kernel-level CSPRNG, with unbiased rejection sampling to eliminate modulo bias. Safe for real-world use.
- 📐 **Dual Entropy Model** — Calculates both **Naive** (theoretical) entropy and **Real** (estimated) entropy, factoring in common attack vectors.
- 🧠 **Multi-Factor Penalty System** — Real entropy is penalized for repeated characters, sequential runs, dictionary word coverage, and low character variety.
- 📖 **Built-in Dictionary** — Checks passwords against a corpus of common words, passwords, and leet-speak substitutions to simulate dictionary and hybrid attacks.
- 🔤 **Leet-Speak Normalization** — Automatically translates substitutions (`4→a`, `3→e`, `@→a`, etc.) before dictionary matching, catching obfuscated weak passwords.
- 🎛️ **Flexible Character Classes** — Choose any combination of lowercase, uppercase, digits, and special characters for generation.
- ✅ **Class Guarantee** — Generated passwords are retried until every selected character class appears at least once.
- 💬 **Spaces Supported** — Spaces are treated as valid characters in both analysis and generation pool sizing.

---

## 🛠️ Prerequisites

### Build Dependencies
- `gcc` (C11 support)
- `make`
- `libm` (math library, standard on Linux)

**Installation on Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install build-essential
```

---

## 🏗️ Installation

```bash
# Compile
gcc -O2 -o entropy entropy.c -lm

# Or with make (if a Makefile is provided)
make
```

---

## 📖 Usage

```bash
./entropy
```

You will be presented with an interactive menu:

```
========= Password Toolkit =========
  1. Verify entropy of a password
  2. Generate a password
  3. Quit
====================================
```

### 1. Verify Entropy

Enter any password — spaces included. The tool will output a full analysis report:

```
--- Results ---
Length              : 12 characters
Character pool size : 72
Bits per character  : 6.17
Repeated chars      : 2
Sequential chars    : 1
Dictionary chars    : 4

NAIVE entropy : 74.01 bits
REAL  entropy : 51.22 bits  (estimate)

Strength assessment : Reasonable
```

### 2. Generate a Password

Choose a length and which character classes to include. The tool generates a cryptographically secure password and immediately runs a full entropy analysis on it.

---

## 📊 Entropy Model

### Naive Entropy (Theoretical)
```
NAIVE = length × log₂(charset_size)
```
Assumes every character is drawn uniformly and independently from the full character pool.

### Real Entropy (Estimated)
Applies penalties to the naive value based on observable weaknesses:

| Penalty Factor | Calculation |
|---|---|
| Repeated characters | `repeats × bits_per_char` |
| Sequential runs (abc, 123…) | `sequences × bits_per_char × 0.5` |
| Dictionary word coverage | `dict_chars × bits_per_char × 0.75` |
| Low character variety (≤1 class) | `naive × 0.10` |

### Strength Thresholds

| Real Entropy | Verdict |
|---|---|
| < 28 bits | Very weak |
| 28 – 35 bits | Weak |
| 36 – 59 bits | Reasonable |
| 60 – 127 bits | Strong |
| ≥ 128 bits | Very strong |

---

## 🔒 Security Notes

- Password generation uses `getrandom()` with **rejection sampling** to ensure a perfectly uniform distribution — no modulo bias.
- Short reads and `EINTR` interruptions from `getrandom()` are handled gracefully with automatic retry loops.
- Generated passwords are held in stack-allocated buffers and never written to disk.
- The entropy estimator is a **heuristic model**, not a formal cryptographic proof. It is designed to surface obvious weaknesses, not to replace professional security audits.

---

## 📄 License

This project is released under the **MIT License**.

---

*Part of the Password & Cryptographic Utilities collection*
