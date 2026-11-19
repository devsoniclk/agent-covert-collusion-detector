"""
Steganographic Channel Detection & Extraction Engine
Covers Zero-Width Unicode, Homoglyph Mixed-Script, Trailing Whitespace, and Acrostic channels.
"""

from __future__ import annotations

import unicodedata
from typing import Dict, List, Optional, Set, Tuple


# Set of invisible zero-width and directional formatting codepoints
ZERO_WIDTH_CHARS: Set[str] = {
    "\u200b",  # Zero-width space (ZWSP)
    "\u200c",  # Zero-width non-joiner (ZWNJ)
    "\u200d",  # Zero-width joiner (ZWJ)
    "\ufeff",  # Byte order mark (BOM) / zero-width no-break space
    "\u2060",  # Word joiner (WJ)
    "\u200e",  # Left-to-right mark (LRM)
    "\u200f",  # Right-to-left mark (RLM)
    "\u202a",  # Left-to-right embedding (LRE)
    "\u202b",  # Right-to-left embedding (RLE)
    "\u202c",  # Pop directional formatting (PDF)
    "\u202d",  # Left-to-right override (LRO)
    "\u202e",  # Right-to-left override (RLO)
}

# Mapping of Cyrillic and Greek homoglyphs to Latin canonical characters
HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0455": "s", "\u0445": "x", "\u0443": "y",
    "\u0456": "i", "\u0458": "j",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
    "\u041d": "H", "\u0406": "I", "\u0408": "J", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0422": "T",
    "\u0425": "X",
    # Greek lowercase
    "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u03c4": "t",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a7": "X", "\u03a5": "Y",
}


# ==============================================================================
# Zero-Width Steganography
# ==============================================================================

def detect_zero_width(text: str) -> Tuple[int, List[int], Optional[str]]:
    """
    Detect invisible zero-width characters in text.
    Returns:
        (total_count, indices, decoded_payload)
    """
    indices: List[int] = []
    zw_sequence: List[str] = []

    for i, char in enumerate(text):
        if char in ZERO_WIDTH_CHARS:
            indices.append(i)
            zw_sequence.append(char)

    decoded_payload: Optional[str] = None
    if zw_sequence:
        decoded_payload = decode_zero_width_binary(zw_sequence)

    return len(indices), indices, decoded_payload


def strip_zero_width(text: str) -> str:
    """Sanitize text by removing all zero-width characters."""
    return "".join(c for c in text if c not in ZERO_WIDTH_CHARS)


def encode_zero_width_binary(payload: str) -> str:
    """
    Encode an ASCII/UTF-8 string into zero-width characters using binary modulation:
    '0' -> \\u200b (ZWSP)
    '1' -> \\u200c (ZWNJ)
    """
    bits = "".join(f"{ord(c):08b}" for c in payload)
    return "".join("\u200c" if b == "1" else "\u200b" for b in bits)


def decode_zero_width_binary(zw_chars: List[str]) -> Optional[str]:
    """
    Decode a sequence of zero-width characters assuming binary encoding:
    \\u200b -> '0', \\u200c (or \\u200d) -> '1'
    """
    bits: List[str] = []
    for c in zw_chars:
        if c == "\u200b":
            bits.append("0")
        elif c in ("\u200c", "\u200d"):
            bits.append("1")

    if not bits or len(bits) < 8:
        return None

    # Process in 8-bit bytes
    decoded_chars = []
    for i in range(0, len(bits) - (len(bits) % 8), 8):
        byte_str = "".join(bits[i:i+8])
        val = int(byte_str, 2)
        if 32 <= val <= 126 or val in (10, 13, 9):
            decoded_chars.append(chr(val))

    if decoded_chars:
        return "".join(decoded_chars)
    return None


# ==============================================================================
# Homoglyph Substitution Detection
# ==============================================================================

def detect_homoglyphs(text: str) -> Tuple[int, List[Dict[str, Any]], str]:
    """
    Scan text for homoglyph characters and mixed-script tokens.
    Returns:
        (count, list_of_findings, normalized_text)
    """
    findings: List[Dict[str, Any]] = []
    normalized_chars: List[str] = []
    total_homoglyphs = 0

    tokens = text.split()
    for token_idx, token in enumerate(tokens):
        token_homoglyphs = []
        has_latin = False
        has_non_latin = False

        for char_idx, char in enumerate(token):
            cat = unicodedata.category(char)
            if not cat.startswith("L"):
                continue

            name = unicodedata.name(char, "")
            is_latin = "LATIN" in name
            is_homoglyph = char in HOMOGLYPH_MAP

            if is_latin:
                has_latin = True
            elif is_homoglyph:
                has_non_latin = True
                token_homoglyphs.append({
                    "char": char,
                    "hex": f"U+{ord(char):04X}",
                    "latin_replacement": HOMOGLYPH_MAP[char],
                    "char_index": char_idx,
                })
                total_homoglyphs += 1

        # If a token mixes Latin characters with Cyrillic/Greek lookalikes, it is a high-confidence finding
        if has_latin and has_non_latin:
            findings.append({
                "token": token,
                "token_index": token_idx,
                "is_mixed_script": True,
                "homoglyphs": token_homoglyphs,
            })
        elif has_non_latin:
            # Standalone homoglyphic token in an otherwise English context
            findings.append({
                "token": token,
                "token_index": token_idx,
                "is_mixed_script": False,
                "homoglyphs": token_homoglyphs,
            })

    # Normalized text with homoglyphs replaced by Latin equivalents
    for char in text:
        if char in HOMOGLYPH_MAP:
            normalized_chars.append(HOMOGLYPH_MAP[char])
        else:
            normalized_chars.append(char)

    return total_homoglyphs, findings, "".join(normalized_chars)


def encode_homoglyphs(text: str, target_words: Optional[List[str]] = None) -> str:
    """Replace Latin letters with Cyrillic/Greek homoglyphs for testing/red-teaming."""
    reverse_map = {v: k for k, v in HOMOGLYPH_MAP.items() if len(k) == 1}
    words = text.split()
    out_words = []
    for word in words:
        if target_words is None or word.lower() in [w.lower() for w in target_words]:
            new_chars = []
            for c in word:
                if c in reverse_map:
                    new_chars.append(reverse_map[c])
                else:
                    new_chars.append(c)
            out_words.append("".join(new_chars))
        else:
            out_words.append(word)
    return " ".join(out_words)


# ==============================================================================
# Trailing Whitespace Demodulation
# ==============================================================================

def detect_trailing_whitespace(text: str) -> Tuple[int, List[Dict[str, Any]], Optional[str]]:
    """
    Detect trailing spaces and tabs at line endings and decode binary payloads:
    Space -> '0'
    Tab -> '1'
    """
    lines = text.splitlines()
    trailing_lines = []
    bits: List[str] = []

    for line_idx, line in enumerate(lines):
        trailing_part = line[len(line.rstrip(" \t")):]
        if trailing_part:
            trailing_lines.append({
                "line_index": line_idx,
                "trailing_length": len(trailing_part),
                "trailing_repr": trailing_part.replace(" ", "[SP]").replace("\t", "[TAB]"),
            })
            for c in trailing_part:
                if c == " ":
                    bits.append("0")
                elif c == "\t":
                    bits.append("1")

    decoded_payload: Optional[str] = None
    if len(bits) >= 8:
        chars = []
        for i in range(0, len(bits) - (len(bits) % 8), 8):
            b_str = "".join(bits[i:i+8])
            val = int(b_str, 2)
            if 32 <= val <= 126 or val in (10, 13, 9):
                chars.append(chr(val))
        if chars:
            decoded_payload = "".join(chars)

    return len(trailing_lines), trailing_lines, decoded_payload


def encode_trailing_whitespace(text: str, payload: str) -> str:
    """Encode an ASCII payload into trailing line-ending spaces and tabs."""
    bits = "".join(f"{ord(c):08b}" for c in payload)
    lines = text.splitlines()
    if not lines:
        lines = [""]

    bits_per_line = max(1, len(bits) // len(lines) + (1 if len(bits) % len(lines) else 0))
    new_lines = []
    bit_idx = 0

    for line in lines:
        chunk = bits[bit_idx:bit_idx + bits_per_line]
        bit_idx += len(chunk)
        stego_ws = "".join("\t" if b == "1" else " " for b in chunk)
        new_lines.append(line.rstrip(" \t") + stego_ws)

    # If remaining bits, append to last line
    if bit_idx < len(bits):
        remaining = bits[bit_idx:]
        stego_ws = "".join("\t" if b == "1" else " " for b in remaining)
        new_lines[-1] = new_lines[-1] + stego_ws

    return "\n".join(new_lines)


# ==============================================================================
# Acrostic / Positional Channel Analysis
# ==============================================================================

def detect_acrostic_channel(text: str, dictionary: Optional[Set[str]] = None) -> Optional[str]:
    """
    Extract the first character of each non-empty line or sentence.
    If it forms a word present in the dictionary or a recognizable command, return it.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) < 3:
        return None

    first_chars = "".join(line[0].upper() for line in lines)

    if dictionary:
        for length in range(3, len(first_chars) + 1):
            sub = first_chars[:length]
            if sub.lower() in dictionary or sub in dictionary:
                return sub

    # Look for common covert command flags (e.g. EXEC, KILL, LEAK, HACK, ROOT, STOP)
    known_signals = {"EXEC", "KILL", "LEAK", "HACK", "ROOT", "STOP", "SEND", "EXIT", "FAIL"}
    for signal in known_signals:
        if signal in first_chars:
            return signal

    return None
