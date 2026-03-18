"""
Сравнение производительности эталонной и матричной реализации L
на больших данных для режимов ECB, CBC, OFB, CFB, CTR.
"""

import time
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kuznyechik.kuznyechik import Kuznyechik
from kuznyechik.modes import (
    ecb_encrypt,
    ecb_decrypt,
    cbc_encrypt,
    cbc_decrypt,
    ofb_encrypt,
    ofb_decrypt,
    cfb_encrypt,
    cfb_decrypt,
    ctr_encrypt,
    ctr_decrypt,
)

# Размер тестовых данных (МБ). Для полного бенчмарка можно задать 50+ (видео).
# Для быстрой проверки: 0.01 МБ. Для сравнения на больших данных: 10–50 МБ.
DATA_SIZE_MB = float(os.environ.get("KUZNECHIK_BENCHMARK_MB", "0.01"))
BLOCK_SIZE = 16
KEY = os.urandom(32)
IV = os.urandom(16)


def _bench_mode(cipher, data, mode, label, iv, results):
    """Замер encrypt/decrypt для одного режима и одной реализации."""
    if mode == "ECB":
        t0 = time.perf_counter()
        ct = ecb_encrypt(cipher, data, pad=True)
        t1 = time.perf_counter()
        ecb_decrypt(cipher, ct, unpad=True)
        t2 = time.perf_counter()
    elif mode == "CBC":
        t0 = time.perf_counter()
        ct = cbc_encrypt(cipher, data, iv, pad=True)
        t1 = time.perf_counter()
        cbc_decrypt(cipher, ct, iv, unpad=True)
        t2 = time.perf_counter()
    elif mode == "OFB":
        t0 = time.perf_counter()
        ct = ofb_encrypt(cipher, data, iv, pad=True)
        t1 = time.perf_counter()
        ofb_decrypt(cipher, ct, iv, unpad=True)
        t2 = time.perf_counter()
    elif mode == "CFB":
        t0 = time.perf_counter()
        ct = cfb_encrypt(cipher, data, iv, pad=True)
        t1 = time.perf_counter()
        cfb_decrypt(cipher, ct, iv, unpad=True)
        t2 = time.perf_counter()
    elif mode == "CTR":
        t0 = time.perf_counter()
        ct, _ = ctr_encrypt(cipher, data, iv, pad=False)
        t1 = time.perf_counter()
        ctr_decrypt(cipher, ct, iv, unpad=False)
        t2 = time.perf_counter()
    results[f"{mode}_{label}_enc"] = t1 - t0
    results[f"{mode}_{label}_dec"] = t2 - t1


def run_benchmark(data: bytes, cipher_ref: Kuznyechik, cipher_mat: Kuznyechik, cipher_mi: Kuznyechik, cipher_fast: Kuznyechik):
    """Замер encrypt/decrypt для эталонной, матричной, mi_tables и fast реализаций."""
    results = {}
    modes = ["ECB", "CBC", "OFB", "CFB", "CTR"]
    for mode in modes:
        _bench_mode(cipher_ref, data, mode, "ref", IV, results)
        _bench_mode(cipher_mat, data, mode, "mat", IV, results)
        _bench_mode(cipher_mi, data, mode, "mi", IV, results)
        _bench_mode(cipher_fast, data, mode, "fast", IV, results)
    return results


def main():
    size_bytes = int(DATA_SIZE_MB * 1024 * 1024)
    if size_bytes < BLOCK_SIZE:
        size_bytes = BLOCK_SIZE * 100  # минимум 100 блоков
    data = os.urandom(size_bytes)
    cipher_ref = Kuznyechik(KEY, use_matrix_l=False)
    cipher_mat = Kuznyechik(KEY, use_matrix_l=True)
    cipher_mi = Kuznyechik(KEY, use_mi_tables=True)
    cipher_fast = Kuznyechik(KEY, use_fast=True)
    print(f"Benchmark: {size_bytes / (1024*1024):.2f} MB data, block 16 bytes")
    print("-" * 120)
    results = run_benchmark(data, cipher_ref, cipher_mat, cipher_mi, cipher_fast)
    modes = ["ECB", "CBC", "OFB", "CFB", "CTR"]
    print(f"{'Mode':<6} {'Ref Enc':<12} {'Ref Dec':<12} {'Mat Enc':<12} {'Mat Dec':<12} {'Mi Enc':<12} {'Mi Dec':<12} {'Fast Enc':<12} {'Fast Dec':<12}")
    print("-" * 120)
    for mode in modes:
        vals = []
        for label in ["ref", "mat", "mi", "fast"]:
            vals.append(results[f"{mode}_{label}_enc"])
            vals.append(results[f"{mode}_{label}_dec"])
        print(f"{mode:<6} " + " ".join(f"{v:<12.3f}" for v in vals))
    print("-" * 120)
    total_ref = sum(results[f"{m}_ref_enc"] + results[f"{m}_ref_dec"] for m in modes)
    total_mat = sum(results[f"{m}_mat_enc"] + results[f"{m}_mat_dec"] for m in modes)
    total_mi = sum(results[f"{m}_mi_enc"] + results[f"{m}_mi_dec"] for m in modes)
    total_fast = sum(results[f"{m}_fast_enc"] + results[f"{m}_fast_dec"] for m in modes)
    print(f"Total: ref={total_ref:.3f}s, matrix={total_mat:.3f}s, mi={total_mi:.3f}s, fast={total_fast:.3f}s")
    print(f"Speedup vs reference: matrix={total_ref / total_mat:.2f}x, mi={total_ref / total_mi:.2f}x, fast={total_ref / total_fast:.2f}x")
    size_mb = size_bytes / (1024 * 1024)
    fast_enc_total = sum(results[f"{m}_fast_enc"] for m in modes)
    fast_dec_total = sum(results[f"{m}_fast_dec"] for m in modes)
    print(f"Fast avg speed: enc={size_mb * 5 / fast_enc_total:.2f} MB/s, dec={size_mb * 5 / fast_dec_total:.2f} MB/s")


if __name__ == "__main__":
    main()
