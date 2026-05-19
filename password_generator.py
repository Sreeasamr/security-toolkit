#!/usr/bin/env python3
"""
Password Generator
------------------
Author : Sreevasa M R
GitHub : github.com/sreevasamr
About  : Generates strong, customizable passwords and checks their strength.
         Supports bulk generation and passphrase mode.

Usage examples:
  python password_generator.py
  python password_generator.py -l 20 -n 5
  python password_generator.py --passphrase
  python password_generator.py -l 16 --no-symbols
"""

import secrets
import string
import argparse
import math

BANNER = r"""
  ____                                     _    
 |  _ \ __ _ ___ _____      _____  _ __ __| |   
 | |_) / _` / __/ __\ \ /\ / / _ \| '__/ _` |   
 |  __/ (_| \__ \__ \\ V  V / (_) | | | (_| |   
 |_|   \__,_|___/___/ \_/\_/ \___/|_|  \__,_|   
  / ___| ___ _ __   ___ _ __ __ _| |_ ___  _ __ 
 | |  _ / _ \ '_ \ / _ \ '__/ _` | __/ _ \| '__|
 | |_| |  __/ | | |  __/ | | (_| | || (_) | |   
  \____|\___|_| |_|\___|_|  \__,_|\__\___/|_|   

  By Sreevasa M R | Ethical Use Only
"""

# Wordlist for passphrase mode
WORDS = [
    "alpha", "bravo", "cipher", "delta", "echo", "foxtrot", "gamma", "hacker",
    "india", "juliet", "kilo", "linux", "mike", "november", "oscar", "proxy",
    "quebec", "romeo", "sierra", "tango", "uniform", "victor", "whiskey",
    "xray", "yankee", "zulu", "anchor", "beacon", "castle", "dagger", "eagle",
    "falcon", "ghost", "hunter", "igloo", "jaguar", "knight", "laser", "matrix",
    "nexus", "orbit", "phantom", "quartz", "raven", "shadow", "thunder", "ultra",
    "viper", "wizard", "xenon", "yellow", "zenith", "arrow", "blade", "cloud",
    "dragon", "ember", "flame", "glyph", "hydra", "input", "joker", "karma"
]


def calculate_entropy(password: str) -> float:
    """Calculate password entropy in bits."""
    charset_size = 0
    if any(c.islower() for c in password):
        charset_size += 26
    if any(c.isupper() for c in password):
        charset_size += 26
    if any(c.isdigit() for c in password):
        charset_size += 10
    if any(c in string.punctuation for c in password):
        charset_size += 32
    if charset_size == 0:
        return 0.0
    return len(password) * math.log2(charset_size)


def strength_label(entropy: float) -> tuple[str, str]:
    """Return strength label and color hint based on entropy."""
    if entropy < 28:
        return "VERY WEAK  ", "❌"
    elif entropy < 36:
        return "WEAK       ", "⚠️ "
    elif entropy < 60:
        return "MODERATE   ", "🔶"
    elif entropy < 80:
        return "STRONG     ", "✅"
    else:
        return "VERY STRONG", "🔒"


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False
) -> str:
    """Generate a cryptographically secure password."""
    charset = ""
    required = []

    lower = string.ascii_lowercase
    upper = string.ascii_uppercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    if exclude_ambiguous:
        lower = lower.replace("l", "").replace("o", "")
        upper = upper.replace("I", "").replace("O", "")
        digits = digits.replace("0", "").replace("1", "")

    if use_lower:
        charset += lower
        required.append(secrets.choice(lower))
    if use_upper:
        charset += upper
        required.append(secrets.choice(upper))
    if use_digits:
        charset += digits
        required.append(secrets.choice(digits))
    if use_symbols:
        charset += symbols
        required.append(secrets.choice(symbols))

    if not charset:
        raise ValueError("At least one character type must be selected.")

    # Fill remaining length
    remaining = length - len(required)
    password_chars = required + [secrets.choice(charset) for _ in range(remaining)]

    # Shuffle to avoid predictable positions
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def generate_passphrase(word_count: int = 4, separator: str = "-") -> str:
    """Generate a memorable passphrase."""
    words = [secrets.choice(WORDS) for _ in range(word_count)]
    number = secrets.randbelow(9999)
    symbol = secrets.choice("!@#$%")
    return separator.join(words) + separator + str(number) + symbol


def print_password_info(password: str, index: int = None):
    """Print password with entropy and strength."""
    entropy = calculate_entropy(password)
    label, icon = strength_label(entropy)
    prefix = f"  [{index}] " if index is not None else "  "
    print(f"{prefix}{password}")
    print(f"       Strength : {icon} {label} ({entropy:.1f} bits entropy)")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Password Generator by Sreevasa M R",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-l", "--length", type=int, default=16,
                        help="Password length (default: 16)")
    parser.add_argument("-n", "--count", type=int, default=1,
                        help="Number of passwords to generate (default: 1)")
    parser.add_argument("--no-upper", action="store_true",
                        help="Exclude uppercase letters")
    parser.add_argument("--no-lower", action="store_true",
                        help="Exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true",
                        help="Exclude digits")
    parser.add_argument("--no-symbols", action="store_true",
                        help="Exclude symbols")
    parser.add_argument("--no-ambiguous", action="store_true",
                        help="Exclude ambiguous characters (0, O, l, 1, I)")
    parser.add_argument("--passphrase", action="store_true",
                        help="Generate a memorable passphrase instead")
    parser.add_argument("--words", type=int, default=4,
                        help="Number of words in passphrase (default: 4)")

    args = parser.parse_args()

    print(BANNER)

    if args.passphrase:
        print(f"  Generating {args.count} passphrase(s)...\n")
        for i in range(1, args.count + 1):
            pw = generate_passphrase(word_count=args.words)
            print_password_info(pw, i if args.count > 1 else None)
    else:
        if args.length < 8:
            print("  [!] Warning: Password length below 8 is not recommended.\n")
        print(f"  Generating {args.count} password(s) of length {args.length}...\n")
        for i in range(1, args.count + 1):
            pw = generate_password(
                length=args.length,
                use_upper=not args.no_upper,
                use_lower=not args.no_lower,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                exclude_ambiguous=args.no_ambiguous
            )
            print_password_info(pw, i if args.count > 1 else None)

    print("  ⚠  For ethical and authorized use only.")


if __name__ == "__main__":
    main()
