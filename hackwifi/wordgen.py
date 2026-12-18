"""
wordgen.py - Auto-generate WiFi password wordlists from target info.

Generates targeted wordlists from:
    - Target SSID (split, mutate, combine)
    - Target BSSID / MAC
    - Common password patterns
    - Leet speak, case variants, suffixes/prefixes
    - Keyboard patterns, repeated chars

Usage:
    from hackwifi import wordgen
    words = wordgen.generate_from_ssid("MyCoffeeShop", extra_words=["coffee","wifi"])
    wordgen.save_wordlist(words, "wordlists/target_mycOFFeeshop.txt")
"""

import itertools
import os
import re
import string
from typing import List, Set

from . import utils


# ---------------------------------------------------------------------------
# Core generation helpers
# ---------------------------------------------------------------------------
def _leet_variants(word: str) -> Set[str]:
    """Generate leet-speak variants of a word."""
    mappings = [
        {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7", "l": "1", "g": "9", "b": "8"},
        {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7", "l": "|", "g": "9"},
        {"a": "4", "e": "3", "i": "!\"", "o": "0", "s": "5", "t": "+", "l": "1"},
    ]
    variants = {word}
    for mapping in mappings:
        v = word.lower()
        for k, rep in mapping.items():
            v = v.replace(k, rep)
        variants.add(v)
        variants.add(v.capitalize())
        variants.add(v.upper())
    return variants


def _case_variants(word: str) -> Set[str]:
    """Generate case variants."""
    return {
        word.lower(),
        word.upper(),
        word.capitalize(),
        word,
        "".join(w.capitalize() for w in word.split()),  # Title Case (multi-word)
    }


def _common_suffixes() -> List[str]:
    """Common password suffixes."""
    return [
        "123", "1234", "12345", "123456", "1!", "123!", "!", "@", "#", "$",
        "2020", "2021", "2022", "2023", "2024", "2025", "2026", "2027",
        "00", "01", "02", "1", "2", "3", "10", "11", "12",
        "!", "??", "***", "99", "007", "999", "9", "8", "7", "6", "5", "4", "3", "2", "1", "0",
        "1q2w3e", "1q2w3e4r", "qwe123", "abc123", "pass123", "word123",
    ]


def _common_prefixes() -> List[str]:
    """Common password prefixes."""
    return [
        "", "the", "my", "your", "its", "is", "was", "not",
        "xX", "xx", "zz", "hw", "wifi", "ap", "net", "wifi_",
        "P@ss", "p@ss", "pass", "Pass", "PASS",
    ]


def _keyboard_patterns() -> List[str]:
    """Common keyboard walk patterns."""
    return [
        "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm",
        "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "qwaszx", "poiuytrewq",
        "lkjhgfdsa", "mnbvcxz", "1234567890", "0987654321",
    ]


def _split_ssid(ssid: str) -> List[str]:
    """Split SSID into words (camelCase, underscores, spaces, digits)."""
    # Insert spaces at camelCase boundaries
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", ssid)
    # Split on non-alphanumeric
    parts = re.split(r"[^a-zA-Z0-9]+", s)
    words = [p for p in parts if p]
    # Also keep the full SSID (lowered) as a word
    if words:
        words.append(ssid.lower())
    return words


# ---------------------------------------------------------------------------
# Main generators
# ---------------------------------------------------------------------------
def generate_from_ssid(ssid: str, extra_words: List[str] = None,
                       max_words: int = 20000) -> List[str]:
    """
    Generate a targeted wordlist from a target SSID.

    Strategy:
      1. Split SSID into component words.
      2. Apply case + leet variants to each word.
      3. Combine words with common suffixes/prefixes.
      4. Add keyboard patterns and numeric variations.
      5. Merge with extra_words (e.g., ["coffee", "wifi"]).

    Args:
        ssid:       target SSID (e.g., "CoffeeShop2024")
        extra_words: additional base words to include
        max_words:  cap on total generated words

    Returns:
        Deduplicated, sorted list of candidate passwords.
    """
    candidates: Set[str] = set()
    extra_words = extra_words or []

    # 1. Base words from SSID
    base_words = _split_ssid(ssid) + extra_words
    # Deduplicate base words (case-insensitive)
    seen = set()
    unique_base = []
    for w in base_words:
        if w.lower() not in seen and w:
            seen.add(w.lower())
            unique_base.append(w)

    # 2. Case + leet variants of each base word
    for word in unique_base:
        candidates |= _case_variants(word)
        candidates |= _leet_variants(word)

    # 3. Word + common suffixes
    suffixes = _common_suffixes()
    for word in unique_base:
        for suffix in suffixes:
            candidates.add(word + suffix)
            candidates.add(word.lower() + suffix)
            candidates.add(word.upper() + suffix)
            candidates.add(word.capitalize() + suffix)
            # leet + suffix
            for lv in list(_leet_variants(word))[:2]:
                candidates.add(lv + suffix)

    # 4. Word + common prefixes
    prefixes = _common_prefixes()
    for word in unique_base:
        for prefix in prefixes:
            if prefix:
                candidates.add(prefix + word)
                candidates.add(prefix + word.lower())
                candidates.add(prefix + word.capitalize())

    # 5. Two-word combinations (SSID words + extra)
    combo_words = unique_base[:8] + extra_words[:8]
    for w1, w2 in itertools.product(combo_words, combo_words):
        if w1 == w2:
            continue
        candidates.add(w1 + w2)
        candidates.add(w1.lower() + w2.lower())
        candidates.add(w1.capitalize() + w2.capitalize())
        candidates.add(w1 + w2 + "123")
        candidates.add(w1 + w2 + "!")
        candidates.add(w1 + w2 + "2024")
        candidates.add(w1 + w2 + "2025")
        candidates.add(w1 + w2 + "2026")

    # 6. Numeric-only variations from SSID digits
    digits = re.sub(r"\D", "", ssid)
    if digits:
        for length in range(4, 9):
            if len(digits) >= length:
                candidates.add(digits[:length])
        candidates.add(digits)
        candidates.add(digits + "!")
        candidates.add(digits + "!!")

    # 7. Keyboard patterns
    for kp in _keyboard_patterns():
        candidates.add(kp)
        candidates.add(kp.capitalize())
        candidates.add(kp + "123")
        candidates.add(kp + "!")

    # 8. SSID-specific patterns (e.g., "WiFi_Name" -> "WiFi_Name123")
    candidates.add(ssid)
    candidates.add(ssid.lower())
    candidates.add(ssid.upper())
    candidates.add(ssid + "123")
    candidates.add(ssid + "!")
    candidates.add(ssid + "2024")
    candidates.add(ssid + "2025")
    candidates.add(ssid + "2026")
    candidates.add(ssid.replace(" ", "") + "123")
    candidates.add(ssid.replace(" ", "_") + "!")

    # 9. Repeated character patterns
    for word in unique_base[:5]:
        w = word.lower()
        if len(w) >= 3:
            candidates.add(w * 2)
            candidates.add(w * 3)
            candidates.add(w + w[::-1])  # palindrome-ish

    # Filter: min length 4, max length 32, remove empties
    candidates = {c for c in candidates if c and 4 <= len(c) <= 32}

    # Cap at max_words (keep most "likely" — shorter + alphanumeric-first)
    result = sorted(candidates, key=lambda x: (len(x), x.lower()))
    if len(result) > max_words:
        result = result[:max_words]

    return result


def generate_from_bssid(bssid: str) -> List[str]:
    """
    Generate candidates from a BSSID/MAC address.
    Common patterns: MAC itself, MAC without separators, last 6 hex chars, etc.
    """
    clean = bssid.replace(":", "").replace("-", "").upper()
    candidates = set()
    candidates.add(bssid)
    candidates.add(bssid.lower())
    candidates.add(clean)
    candidates.add(clean.lower())
    candidates.add(clean[-6:])
    candidates.add(clean[-6:].lower())
    candidates.add(clean[:6])
    candidates.add(clean[:6].lower())
    candidates.add(clean + "123")
    candidates.add(clean + "!")
    # OUI (first 3 bytes) as word
    oui = clean[:6]
    candidates.add(oui)
    candidates.add(oui.lower())
    candidates.add(oui + "123")
    return sorted(c for c in candidates if c and len(c) >= 4)


def generate_combined(ssid: str = "", bssid: str = "",
                      extra_words: List[str] = None,
                      max_words: int = 50000) -> List[str]:
    """
    Generate a wordlist combining SSID + BSSID + extra words.
    """
    words: Set[str] = set()
    if ssid:
        words |= set(generate_from_ssid(ssid, extra_words, max_words // 2))
    if bssid:
        words |= set(generate_from_bssid(bssid))
    if extra_words:
        for w in extra_words:
            words |= _case_variants(w)
            words |= _leet_variants(w)
            for suffix in _common_suffixes()[:15]:
                words.add(w + suffix)
                words.add(w.lower() + suffix)
    # Merge and cap
    result = sorted(words, key=lambda x: (len(x), x.lower()))
    return result[:max_words]


def save_wordlist(words: List[str], path: str = "wordlists/generated.txt") -> str:
    """
    Save generated wordlist to file.

    Args:
        words: list of candidate passwords
        path:  output file path

    Returns:
        the path written to
    """
    utils.ensure_dir(os.path.dirname(path) or ".")
    with open(path, "w") as f:
        for w in words:
            f.write(w + "\n")
    utils.log(f"Wordlist disimpan: {path} ({len(words):,} kata)", "ok", "WORDGEN")
    return path


def load_wordlist(path: str) -> List[str]:
    """Load a wordlist from file."""
    if not os.path.exists(path):
        utils.log(f"Wordlist tidak ditemukan: {path}", "error", "WORDGEN")
        return []
    with open(path, "r", errors="ignore") as f:
        return [line.strip() for line in f if line.strip()]


# ---------------------------------------------------------------------------
# CLI-friendly entry point
# ---------------------------------------------------------------------------
def auto_generate(ssid: str = "", bssid: str = "", extra: List[str] = None,
                  output: str = "wordlists/generated.txt",
                  max_words: int = 20000) -> dict:
    """
    Auto-generate and save a wordlist. Convenience wrapper for CLI.

    Returns:
        dict with stats and output path
    """
    utils.log(f"Membuat wordlist otomatis untuk SSID='{ssid}' BSSID='{bssid}'", "info", "WORDGEN")
    words = generate_combined(ssid, bssid, extra, max_words)
    path = save_wordlist(words, output)
    return {
        "ssid": ssid,
        "bssid": bssid,
        "word_count": len(words),
        "output": path,
        "sample": words[:10],
    }