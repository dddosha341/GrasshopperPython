#!/bin/bash
# Сравнение производительности Кузнечика на CPython и PyPy
MB=${1:-1}

echo "=== CPython ($(python3 --version 2>&1)) ==="
KUZNECHIK_BENCHMARK_MB=$MB python3 -m kuznyechik.benchmark
echo ""
echo "=== PyPy ($(pypy3 --version 2>&1 | head -1)) ==="
KUZNECHIK_BENCHMARK_MB=$MB pypy3 -m kuznyechik.benchmark
