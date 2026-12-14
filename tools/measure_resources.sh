#!/usr/bin/env bash
# RQ4: stack'o išteklių matavimas per `docker stats` -> CSV.
# Matuoja RAM/CPU kiekvienam konteineriui + Loki srautų skaičių laikui bėgant,
# kad būtų galima palyginti bazinį stack'ą su Windows/Sysmon telemetrija (pilna vs apkarpyta).
#
#   tools/measure_resources.sh                         # 60 x 10s = 10 min į resources-<ts>.csv
#   DURATION=1800 INTERVAL=15 OUT=full.csv tools/measure_resources.sh
#
# Palyginimui: paleiskite be endpoint'ų, po to su `--profile endpoints` ir Windows VM.
set -euo pipefail
INTERVAL="${INTERVAL:-10}"
DURATION="${DURATION:-600}"
OUT="${OUT:-resources-$(date +%Y%m%d-%H%M%S).csv}"
LOKI_CONTAINER="${LOKI_CONTAINER:-loki}"   # Loki neturi host prievado — metrikos per docker exec
PROJECT="${COMPOSE_PROJECT_NAME:-kursinis}"

echo "timestamp,container,cpu_pct,mem_used_mb,mem_pct,loki_streams" > "$OUT"
end=$(( $(date +%s) + DURATION ))
echo "[*] Matuojama kas ${INTERVAL}s iki $(date -d "@$end" 2>/dev/null || echo "+${DURATION}s") -> $OUT"

while [ "$(date +%s)" -lt "$end" ]; do
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  # Loki aktyvių srautų skaičius (indekso kardinalumas — RAM pagrindinis veiksnys).
  # Loki 3.x metrika turi etiketę (loki_ingester_memory_streams{tenant="fake"} 10); nepavykus
  # užklausai rašoma NA, ne 0, o `|| true` neleidžia `set -e -o pipefail` nutraukti matavimo.
  streams=$( { timeout 10 docker exec "$LOKI_CONTAINER" wget -T 5 -qO- http://127.0.0.1:3100/metrics 2>/dev/null || true; } \
    | awk '/^loki_ingester_memory_streams[{ ]/ {sum+=$NF; n++} END {if (n) printf "%d", sum; else printf "NA"}')
  # Vienkartinis docker stats momentas visiems projekto konteineriams. Nepavykęs momentas
  # praleidžiamas (pranešimas į stderr): viena klaida neturi nutraukti kelių valandų matavimo.
  stats=$(timeout 30 docker stats --no-stream --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.MemPerc}}' 2>/dev/null || true)
  [ -n "$stats" ] || echo "[!] ${ts}: docker stats nepavyko — momentas praleistas" >&2
  printf '%s\n' "$stats" \
    | { grep -E "^(${PROJECT}[-_]|syslog-ng|loki|grafana|alloy|anomaly-detector|dashboard|loki-eval)" || true; } \
    | while IFS=',' read -r name cpu memusage mempct; do
        mem_mb=$(echo "$memusage" | awk '{
          v=$1; unit=$1;
          sub(/[0-9.]+/,"",unit); sub(/[A-Za-z]+/,"",v);
          if (unit ~ /GiB/) v*=1024; else if (unit ~ /KiB/) v/=1024;
          printf "%.1f", v }')
        echo "${ts},${name},${cpu//%/},${mem_mb},${mempct//%/},${streams}" >> "$OUT"
      done
  sleep "$INTERVAL"
done
echo "[OK] $OUT"
echo "Vidurkis MB pagal konteinerį:"
awk -F',' 'NR>1 {s[$2]+=$4; n[$2]++} END {for (c in s) printf "  %-22s %8.1f MB\n", c, s[c]/n[c]}' "$OUT" | sort
