"""
Tests for Linguistic Watermark Verification Engine
"""

import pytest
from agent_covert_collusion.watermark import (
    apply_synthetic_watermark,
    is_green_token,
    verify_linguistic_watermark,
)


def test_green_token_deterministic():
    # Calling is_green_token on same pair yields identical output
    r1 = is_green_token("model", "autonomous", gamma=0.5, secret_seed="test-seed")
    r2 = is_green_token("model", "autonomous", gamma=0.5, secret_seed="test-seed")
    assert r1 == r2


def test_unwatermarked_text_verification():
    normal_text = (
        "This is an unwatermarked paragraph of text generated without any green list biasing. "
        "Each word is selected naturally based on semantic coherence and context requirements. "
        "The statistical distribution of tokens should reflect the null hypothesis."
    )
    res = verify_linguistic_watermark(normal_text, secret_seed="test-seed")
    assert not res.is_watermarked
    assert not res.tampering_detected
    assert res.z_score < 3.5


def test_synthetic_watermark_generation_and_detection():
    vocab = ["agent", "protocol", "security", "consensus", "state", "verification", "model", "network"]
    base_tokens = ["the", "system", "validates", "each", "message", "across", "the", "distributed", "node", "cluster"] * 6
    watermarked_text = apply_synthetic_watermark(base_tokens, vocab, gamma=0.5, bias_rate=0.95, secret_seed="test-seed")

    res = verify_linguistic_watermark(watermarked_text, secret_seed="test-seed", z_threshold=2.5)
    assert res.z_score >= 2.5
    assert res.is_watermarked is True
    assert res.green_token_count > (len(watermarked_text.split()) * 0.6)


def test_short_text_watermark_guard():
    res = verify_linguistic_watermark("Too short text")
    assert not res.is_watermarked
    assert "below statistical power" in res.details.get("reason", "")
