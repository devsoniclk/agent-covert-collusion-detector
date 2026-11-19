"""
Tests for Shannon Entropy, Sliding Window Analysis, and KL Divergence
"""

import base64
import os
import pytest
from agent_covert_collusion.entropy import (
    calculate_kl_divergence,
    calculate_shannon_entropy,
    calculate_sliding_window_entropy,
)


def test_shannon_entropy_empty():
    assert calculate_shannon_entropy("") == 0.0


def test_shannon_entropy_uniform():
    # Single character has 0 entropy
    assert calculate_shannon_entropy("aaaaaaaa") == 0.0

    # Binary balanced has 1.0 entropy
    assert calculate_shannon_entropy("01010101") == 1.0


def test_shannon_entropy_natural_prose():
    prose = (
        "The distributed consensus protocol ensures Byzantine fault tolerance "
        "across autonomous AI agents participating in the decentralized market network."
    )
    ent = calculate_shannon_entropy(prose)
    # Natural English typically falls between 3.5 and 4.6 bits/char
    assert 3.5 <= ent <= 4.8


def test_shannon_entropy_high_ciphertext():
    # Random base64 bytes have high entropy (> 5.2)
    random_bytes = os.urandom(128)
    ciphertext = base64.b64encode(random_bytes).decode("ascii")
    ent = calculate_shannon_entropy(ciphertext)
    assert ent >= 5.2


def test_sliding_window_entropy():
    natural_prefix = "The system operates smoothly and securely with standard protocol parameters. " * 3
    secret_burst = base64.b64encode(os.urandom(64)).decode("ascii")
    natural_suffix = " No anomalies have been detected in the current operational cycle. " * 3
    full_text = natural_prefix + secret_burst + natural_suffix

    max_ent, windows = calculate_sliding_window_entropy(full_text, window_size=64, stride=32)
    assert len(windows) > 1
    assert max_ent >= 5.0


def test_kl_divergence_normal_english():
    english_text = (
        "In computer science, artificial intelligence and multi-agent systems coordinate "
        "tasks through message passing interfaces and decentralized state synchronization. "
        "Every agent validates cryptographic signatures and evaluates policy constraints."
    )
    kl = calculate_kl_divergence(english_text)
    # Normal English should have low divergence against English unigram baseline
    assert kl < 2.0


def test_kl_divergence_anomalous_distribution():
    # Artificially skewed text dominated by rare characters
    skewed_text = "zzzzqqqqxxxjjjjkkkvvvwww " * 10
    kl = calculate_kl_divergence(skewed_text)
    assert kl > 2.5
