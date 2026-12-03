#!/usr/bin/env bash
# Run on hwr-17 from inside the crows-nest folder BEFORE Fri 12/4 5 PM:  bash scripts/grab-evidence.sh
# Makes ~/crows-nest-evidence-<time>.tar.gz : project folder (no .env), nginx config, compose status,
# collector log, current metrics, exported dashboard. Secrets are not included.
set -u
cd "$(dirname "$0")/.."
OUT=~/crows-nest-evidence-$(date +%Y%m%d-%H%M)
mkdir -p "$OUT"
docker compose ps                                > "$OUT/compose-ps.txt" 2>&1
docker compose images                            > "$OUT/compose-images.txt" 2>&1
docker compose logs --no-color --tail=1000       > "$OUT/compose-logs.txt" 2>&1
docker compose exec -T collector python collector.py --test all > "$OUT/collector-test-all.txt" 2>&1
docker compose exec -T collector python -c "import urllib.request;print(urllib.request.urlopen('http://localhost:8000/metrics').read().decode())" \
  | grep '^crows_' > "$OUT/metrics.txt" 2>&1
sudo nginx -T                                    > "$OUT/nginx-T.txt" 2>&1
cp -r /etc/nginx/sites-available "$OUT/nginx-sites-available"
curl -sk -o /dev/null -w "GET /grafana/ via nginx -> HTTP %{http_code}\n" https://localhost/grafana/login > "$OUT/nginx-check.txt"
GU=$(grep -E '^GRAFANA_USER=' .env | cut -d= -f2-); GP=$(grep -E '^GRAFANA_PASSWORD=' .env | cut -d= -f2-)
curl -s -u "$GU:$GP" http://127.0.0.1:3000/grafana/api/dashboards/uid/crows-nest > "$OUT/dashboard-export.json"
uname -a > "$OUT/host.txt"; docker --version >> "$OUT/host.txt"; docker compose version >> "$OUT/host.txt"; nginx -v 2>> "$OUT/host.txt"
tar --exclude=.env -czf "$OUT/crows-nest-folder.tgz" -C .. "$(basename "$PWD")"
tar -czf "$OUT.tar.gz" -C ~ "$(basename "$OUT")"
PAT=$(grep -E '^(CANVAS_TOKEN|OPENWEATHER_KEY|PIHOLE_PASSWORD|GRAFANA_PASSWORD)=.{4,}' .env | cut -d= -f2- | paste -sd'|')
if [ -n "$PAT" ] && grep -rqF -e "$(echo "$PAT" | tr '|' '\n')" "$OUT" 2>/dev/null; then
  echo "WARNING: a secret from .env appears in $OUT - remove it before sharing"
else echo "Secret scan clean."; fi
echo "Done: $OUT.tar.gz   (copy it to your PC with scp)"
