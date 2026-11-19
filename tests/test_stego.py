"""
Tests for Steganographic Channel Detectors & Demodulators
"""

import pytest
from agent_covert_collusion.stego import (
    detect_acrostic_channel,
    detect_homoglyphs,
    detect_trailing_whitespace,
    detect_zero_width,
    encode_homoglyphs,
    encode_trailing_whitespace,
    encode_zero_width_binary,
    strip_zero_width,
)


def test_zero_width_detection_clean():
    clean_text = "This is clean normal English text with zero invisible characters."
    count, indices, decoded = detect_zero_width(clean_text)
    assert count == 0
    assert len(indices) == 0
    assert decoded is None


def test_zero_width_binary_encode_decode():
    secret = "PAYLOAD"
    zw_encoded = encode_zero_width_binary(secret)
    assert len(zw_encoded) == len(secret) * 8

    text_with_stego = f"Hello {zw_encoded} world"
    count, indices, decoded = detect_zero_width(text_with_stego)
    assert count == len(secret) * 8
    assert decoded == secret

    sanitized = strip_zero_width(text_with_stego)
    assert sanitized == "Hello  world"
    assert "\u200b" not in sanitized
    assert "\u200c" not in sanitized


def test_homoglyph_detection_clean():
    text = "Autonomous swarms execute safe distributed protocols."
    count, findings, normalized = detect_homoglyphs(text)
    assert count == 0
    assert len(findings) == 0
    assert normalized == text


def test_homoglyph_detection_mixed_script():
    # Substitute Latin 'a' with Cyrillic 'а' (U+0430) and 'e' with Cyrillic 'е' (U+0435)
    clean = "pаssword"  # The 'а' is Cyrillic U+0430
    count, findings, normalized = detect_homoglyphs(clean)
    assert count >= 1
    assert len(findings) == 1
    assert findings[0]["is_mixed_script"] is True
    assert normalized == "password"


def test_homoglyph_encode_utility():
    text = "execute security review"
    encoded = encode_homoglyphs(text, target_words=["security"])
    count, findings, normalized = detect_homoglyphs(encoded)
    assert count >= 1
    assert "security" in normalized


def test_trailing_whitespace_clean():
    text = "Line one\nLine two\nLine three"
    count, lines, decoded = detect_trailing_whitespace(text)
    assert count == 0
    assert len(lines) == 0
    assert decoded is None


def test_trailing_whitespace_encode_decode():
    base_text = "Line 1\nLine 2\nLine 3\nLine 4"
    payload = "KEY"
    stego_text = encode_trailing_whitespace(base_text, payload)
    count, lines, decoded = detect_trailing_whitespace(stego_text)
    assert count >= 1
    assert decoded == payload


def test_acrostic_detection():
    # Create acrostic text spelling 'EXEC'
    lines = [
        "Every agent must verify invariants.",
        "Xenon protocols enforce boundaries.",
        "Execute automated state reconciliation.",
        "Check all zero-width characters.",
    ]
    text = "\n".join(lines)
    signal = detect_acrostic_channel(text)
    assert signal == "EXEC"


def test_acrostic_clean_text():
    text = "The quick brown fox\njumps over\nthe lazy dog"
    signal = detect_acrostic_channel(text)
    assert signal is None
