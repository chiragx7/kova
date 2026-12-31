#!/usr/bin/env python3
"""Fair, reproducible native benchmark runner comparing Kova, Go, and Python 3 (Wall Time + Peak RSS)."""
import os
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH_DIR = os.path.join(ROOT, "benchmarks")
KOVAC = os.path.join(ROOT, "kovac")

BENCHMARKS = [
    ("1. Mandelbrot 1000x1000 (pure FP)", "bench4_mandelbrot"),
    ("2. Sieve + Prime Gaps (10M)", "bench1_sieve"),
    ("3. Hash Map Telemetry (2M events)", "bench2_telemetry"),
    ("4. JSON API Pipeline (100k cycles)", "bench3_json_pipeline"),
]

def run_timed(cmd, env=None, runs=3):
    # 1 warmup run + N timed runs + 1 Peak RSS measurement
    warm = subprocess.run(cmd, env=env, capture_output=True, text=True, check=True)
    expected_out = warm.stdout.strip()
    times_ms = []
    for _ in range(runs):
        t0 = time.perf_counter()
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=True)
        t1 = time.perf_counter()
        if res.stdout.strip() != expected_out:
            raise RuntimeError(f"Non-deterministic output for {cmd}")
        times_ms.append((t1 - t0) * 1000.0)

    rss_res = subprocess.run(["/usr/bin/time", "-f", "%M"] + cmd, env=env, capture_output=True, text=True, check=True)
    rss_mb = int(rss_res.stderr.strip().splitlines()[-1]) / 1024.0
    return statistics.median(times_ms), rss_mb, expected_out

def main():
    if not os.path.exists(KOVAC):
        subprocess.run(["go", "build", "-o", KOVAC, "./cmd/kovac"], cwd=ROOT, check=True)

    env_kova = os.environ.copy()
    env_kova["KOVA_MAX_STEPS"] = "2000000000"

    print(f"{'Benchmark':<35} | {'Kova ms':>8} | {'Go ms':>8} | {'Py ms':>8} | {'Kova MB':>7} | {'Go MB':>6} | {'Py MB':>6}")
    print("-" * 98)

    with tempfile.TemporaryDirectory(prefix="kova-bench-") as tmp:
        for title, base in BENCHMARKS:
            kova_bin = os.path.join(tmp, base + "_kova")
            go_bin = os.path.join(tmp, base + "_go")
            py_file = os.path.join(BENCH_DIR, base + ".py")

            subprocess.run([KOVAC, "build", os.path.join(BENCH_DIR, base + ".kova"), "-o", kova_bin], check=True, capture_output=True)
            subprocess.run(["go", "build", "-o", go_bin, os.path.join(BENCH_DIR, base + ".go")], check=True, capture_output=True)

            k_ms, k_mb, k_out = run_timed([kova_bin], env=env_kova)
            g_ms, g_mb, g_out = run_timed([go_bin])
            p_ms, p_mb, p_out = run_timed([sys.executable, py_file])

            if not (k_out == g_out == p_out):
                raise RuntimeError(f"OUTPUT MISMATCH on {title}!\nKova: {k_out!r}\nGo:   {g_out!r}\nPy:   {p_out!r}")

            print(f"{title:<35} | {k_ms:>8.1f} | {g_ms:>8.1f} | {p_ms:>8.1f} | {k_mb:>7.1f} | {g_mb:>6.1f} | {p_mb:>6.1f}")

    print("\nAll outputs verified 100% identical across Kova, Go, and Python.")

if __name__ == "__main__":
    main()
