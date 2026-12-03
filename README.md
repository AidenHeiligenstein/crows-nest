# Crow's Nest

A personal security operations center I built for ITS 3100 (Ohio University, Fall 2026).
Pi-hole on a Raspberry Pi filters my phone's DNS, Tailscale carries that DNS encrypted from anywhere, and a
collector turns Pi-hole stats, the Pi's temperature (SNMP over a Nebula overlay), my Canvas grades and due dates,
and the Athens weather into a Grafana dashboard, with push alerts to my phone through ntfy.

![architecture](docs/architecture.png)

The full write-up with every command and its output is my Build documentation (submitted on Canvas).
`docs/architecture.drawio` opens in draw.io.

## What's here
| Path | What it is |
|---|---|
| `docker-compose.yml` | collector + Prometheus + Grafana (Grafana bound to 127.0.0.1:3000) |
| `collector/collector.py` | polls Pi-hole v6 API, SNMP, TCP node checks, Canvas GraphQL, OpenWeatherMap; Prometheus metrics on :8000; ntfy alerts |
| `prometheus/`, `grafana/` | scrape config, provisioned data source and dashboard |
| `nginx/grafana.conf` | location blocks for serving Grafana at `/grafana/` |
| `pi/pihole/compose.yaml` | Pi-hole v6 in Docker on the Pi (host networking) |
| `pi/nebula-inbound.yml` | Nebula firewall rules on the Pi (SNMP and Pi-hole API only for `monitor`+`hwr-17` certs) |
| `pi/snmpd-after-nebula.conf` | systemd drop-in so snmpd starts after Nebula |
| `scripts/grab-evidence.sh` | backs up configs, logs, metrics and the dashboard, then scans the bundle for secrets |
| `.env.example` | every setting; copy to `.env` (chmod 600). Secrets never go in git |

## Quick start (web server)
```
cp .env.example .env && chmod 600 .env && nano .env
docker compose up -d --build
docker compose exec collector python collector.py --test all     # one source: --test pihole|snmp|nodes|canvas|weather|ntfy
sudo cp nginx/grafana.conf /etc/nginx/snippets/final-grafana.conf   # include it in the 443 server block
sudo nginx -t && sudo systemctl reload nginx
```

## Pi
```
curl -fsSL https://get.docker.com | sudo sh
curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up
cd pi/pihole && echo "PIHOLE_PW=$(openssl rand -hex 10)" > .env && chmod 600 .env && sudo docker compose up -d
```
Then in the Tailscale admin console: DNS → add the Pi's Tailscale IP as a global nameserver → turn on "Override DNS servers".

## Demo helpers
```
docker compose exec collector python collector.py --demo-grade      # simulated grade change
docker compose exec collector python collector.py --demo-briefing   # morning briefing now
```

## Notes
- Canvas totals hidden by an instructor are estimated from graded work using the course's group weights and drop rules (checked against Canvas: 95.04 = 95.04).
- The log filter replaces the token, keys, Pi-hole password, ntfy topic and SNMP community with `***`.
