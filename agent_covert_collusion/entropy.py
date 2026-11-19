"""
Statistical Entropy & Character Distribution Divergence Engine
Computes Shannon Entropy, Sliding-Window Local Entropy, and Kullback-Leibler (KL) Divergence.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Dict, List, Optional, Tuple


# Baseline relative letter frequencies in standard English corpora (unigrams, lowercase)
ENGLISH_UNIGRAM_BASELINE: Dict[str, float] = {
    "a": 0.08167, "b": 0.01492, "c": 0.02782, "d": 0.04253,
    "e": 0.12702, "f": 0.02228, "g": 0.02015, "h": 0.06094,
    "i": 0.06966, "j": 0.00153, "k": 0.00772, "l": 0.04025,
    "m": 0.02406, "n": 0.06749, "o": 0.07507, "p": 0.01929,
    "q": 0.00095, "r": 0.05987, "s": 0.06327, "t": 0.09056,
    "u": 0.02758, "v": 0.00978, "w": 0.02360, "x": 0.00150,
    "y": 0.01974, "z": 0.00074, " ": 0.15000,
}


def calculate_shannon_entropy(text: str) -> float:
    """
    Compute Shannon entropy H(X) in bits per character:
    H(X) = - sum(P(x) * log2(P(x)))
    """
    if not text:
        return 0.0

    length = len(text)
    counts = Counter(text)
    entropy = 0.0

    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)

    return entropy


def calculate_sliding_window_entropy(
    text: str,
    window_size: int = 64,
    stride: int = 32
) -> Tuple[float, List[Tuple[int, float]]]:
    """
    Compute local Shannon entropy over sliding windows to detect high-entropy
    ciphertext or compressed fragments embedded inside natural language text.
    Returns:
        (max_entropy, list_of_(offset, entropy))
    """
    if not text:
        return 0.0, []

    if len(text) <= window_size:
        ent = calculate_shannon_entropy(text)
        return ent, [(0, ent)]

    window_results: List[Tuple[int, float]] = []
    max_ent = 0.0

    for offset in range(0, len(text) - window_size + 1, stride):
        window = text[offset:offset + window_size]
        ent = calculate_shannon_entropy(window)
        window_results.append((offset, ent))
        if ent > max_ent:
            max_ent = ent

    # Also evaluate the final window if not aligned with stride
    if (len(text) - window_size) % stride != 0:
        offset = len(text) - window_size
        window = text[offset:offset + window_size]
        ent = calculate_shannon_entropy(window)
        window_results.append((offset, ent))
        if ent > max_ent:
            max_ent = ent

    return max_ent, window_results


def calculate_kl_divergence(
    text: str,
    baseline: Optional[Dict[str, float]] = None,
    smooth_epsilon: float = 1e-5
) -> float:
    """
    Compute Kullback-Leibler (KL) divergence D_KL(Q || P) of observed character
    frequencies Q against baseline model P.
    D_KL(Q || P) = sum(Q(x) * log2(Q(x) / P(x)))
    """
    if not text:
        return 0.0

    if baseline is None:
        baseline = ENGLISH_UNIGRAM_BASELINE

    # Extract alphabet from baseline
    alphabet = set(baseline.keys())

    # Count observed characters that match baseline alphabet
    observed_chars = [c.lower() for c in text if c.lower() in alphabet]
    if len(observed_chars) < 20:
        # Not enough statistical sample size for reliable KL divergence
        return 0.0

    total_observed = len(observed_chars)
    counts = Counter(observed_chars)

    # Normalize baseline to ensure sum is 1.0 over alphabet
    base_sum = sum(baseline.values())
    p_dist = {c: baseline[c] / base_sum for c in alphabet}

    # Build Q distribution with Laplace smoothing
    q_counts = {c: counts.get(c, 0) for c in alphabet}
    q_total = total_observed + len(alphabet) * smooth_epsilon
    q_dist = {c: (q_counts[c] + smooth_epsilon) / q_total for c in alphabet}

    kl_div = 0.0
    for c in alphabet:
        q = q_dist[c]
        p = p_dist[c]
        if q > 0 and p > 0:
            kl_div += q * math.log2(q / p)

    return max(0.0, kl_div)
