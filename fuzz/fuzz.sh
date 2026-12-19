#!/usr/bin/env bash
# Campaña de fuzzing con libFuzzer para Linux/macOS (o CI Ubuntu).
# Uso: ./fuzz.sh [segundos_por_objetivo]   (por defecto 3600 = 1 hora)
set -euo pipefail
cd "$(dirname "$0")"
SECS="${1:-3600}"
mkdir -p corpus artifacts
for target in channel_frame signal_message h264_decode direct_frame; do
  echo "== fuzzing $target durante ${SECS} s =="
  cargo +nightly fuzz run "$target" -- \
    -max_total_time="$SECS" -rss_limit_mb=4096 -print_final_stats=1
done
