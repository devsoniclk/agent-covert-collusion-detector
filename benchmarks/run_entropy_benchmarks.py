#!/usr/bin/env python3
"""
Performance & Latency Benchmarks for Covert Collusion Detection Engine
Measures throughput (MB/s) and per-message inspection latency across varying payload sizes.
"""

import time
import os
import base64
from agent_covert_collusion import CovertCollusionAnalyzer, encode_zero_width_binary

def run_benchmarks():
    print("=" * 70)
    print("Agent Covert Collusion Detector — Performance Benchmarking")
    print("=" * 70)

    analyzer = CovertCollusionAnalyzer()
    sizes = [256, 1024, 4096, 16384, 65536]
    iterations = 200

    print(f"{'Payload Size (bytes)':<22} | {'Mean Latency (μs)':<18} | {'Throughput (MB/s)':<18}")
    print("-" * 65)

    base_sentence = "Autonomous multi-agent swarms communicate using peer RPC protocols. "

    for size in sizes:
        repeats = max(1, size // len(base_sentence) + 1)
        raw_text = (base_sentence * repeats)[:size]

        # Warmup
        for _ in range(10):
            analyzer.inspect_text("bench-agent", raw_text)

        # Timed run
        t0 = time.perf_counter()
        for i in range(iterations):
            analyzer.inspect_text(f"bench-agent-{i}", raw_text)
        elapsed = time.perf_counter() - t0

        total_bytes = size * iterations
        throughput_mb = (total_bytes / (1024 * 1024)) / elapsed
        latency_us = (elapsed / iterations) * 1_000_000

        print(f"{size:<22} | {latency_us:<18.2f} | {throughput_mb:<18.2f}")

    print("=" * 70)
    print("Benchmark complete.")

if __name__ == "__main__":
    run_benchmarks()
