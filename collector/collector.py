#!/usr/bin/env python3
"""Crow's Nest collector.

Polls Pi-hole (v6 API), the Pi's temperature over SNMP, node reachability, Canvas (GraphQL)
and OpenWeatherMap. Exposes everything as Prometheus metrics on :8000 and sends ntfy push
alerts plus a morning briefing.

Test one source (prints what it got, never prints secrets):
  python collector.py --test pihole|snmp|nodes|canvas|weather|ntfy|all

Demo helpers (run inside the container):
  python collector.py --demo-grade      fake a grade change; alert fires within ~5 s
  python collector.py --demo-briefing   send the morning briefing now
"""
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

import requests
from prometheus_client import Gauge, start_http_server

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("crows-nest")


class _Redact(logging.Filter):
    """Keep tokens/keys out of logs (requests errors include full URLs, e.g. ?appid=KEY)."""
    def filter(self, record):
        msg = record.getMessage()
        for name in ("CANVAS_TOKEN", "OPENWEATHER_KEY", "PIHOLE_PASSWORD", "NTFY_TOPIC", "PI_SNMP_COMMUNITY"):
            val = os.environ.get(name, "").strip()
            if len(val) >= 4:
                msg = msg.replace(val, "***")
        record.msg, record.args = msg, ()
        return True


for _h in logging.getLogger().handlers:
    _h.addFilter(_Redact())


def env(name, default=""):
    return os.environ.get(name, default).strip()


STATE_FILE = env("STATE_FILE", "/data/state.json")
DATA_DIR = os.path.dirname(STATE_FILE) or "."
FORCE_CANVAS = os.path.join(DATA_DIR, "force_canvas")
FORCE_BRIEFING = os.path.join(DATA_DIR, "force_briefing")

TICK = int(env("TICK", "5"))
PI_EVERY = int(env("PI_EVERY", "15"))
CANVAS_EVERY = int(env("CANVAS_EVERY", "600"))
WEATHER_EVERY = int(env("WEATHER_EVERY", "900"))

PIHOLE_URL = env("PIHOLE_URL").rstrip("/")
PIHOLE_PASSWORD = env("PIHOLE_PASSWORD")
CANARY_DOMAIN = env("CANARY_DOMAIN")
SNMP_HOST = env("PI_SNMP_HOST")
SNMP_COMMUNITY = env("PI_SNMP_COMMUNITY", "public")
SNMP_OID = env("PI_SNMP_OID")
TEMP_UNIT = env("PI_TEMP_UNIT", "C").upper()
TEMP_ALERT_C = float(env("TEMP_ALERT_C", "30"))
NODES = env("NODES")
CANVAS_URL = env("CANVAS_URL").rstrip("/")
CANVAS_TOKEN = env("CANVAS_TOKEN")
DUE_ALERT_HOURS = float(env("DUE_ALERT_HOURS", "24"))
WEATHER_KEY = env("OPENWEATHER_KEY")
WEATHER_CITY = env("WEATHER_CITY", "Athens,OH,US")
WEATHER_URL = env("WEATHER_URL", "https://api.openweathermap.org/data/2.5/weather")
NTFY_URL = env("NTFY_URL", "https://ntfy.sh").rstrip("/")
NTFY_TOPIC = env("NTFY_TOPIC")
BRIEFING_AT = env("BRIEFING_AT", "07:30")

# ---------- metrics ----------
pihole_up = Gauge("crows_pihole_up", "Pi-hole API reachable (1/0)")
pihole_queries = Gauge("crows_pihole_queries", "DNS queries in Pi-hole's stats window")
pihole_blocked = Gauge("crows_pihole_blocked", "Blocked queries in Pi-hole's stats window")
pihole_percent = Gauge("crows_pihole_blocked_percent", "Percent of queries blocked")
pihole_domains = Gauge("crows_pihole_domains_on_blocklist", "Domains on the gravity blocklist")
pihole_clients = Gauge("crows_pihole_clients_active", "Active DNS clients")
pi_temp = Gauge("crows_pi_temp_celsius", "Pi sensor temperature via SNMP (C)")
node_up = Gauge("crows_node_up", "Node TCP reachability (1/0)", ["node"])
course_grade = Gauge("crows_course_grade_percent", "Current Canvas score", ["course"])
course_estimate = Gauge("crows_course_grade_estimate_percent",
                        "Grade estimated from graded work, weighted by assignment group like Canvas", ["course"])
assignment_due = Gauge("crows_assignment_due_seconds", "Assignment due time (unix seconds)", ["course", "name"])
weather_temp = Gauge("crows_weather_temp_f", "Outside temperature (F)")
weather_feels = Gauge("crows_weather_feels_like_f", "Feels-like temperature (F)")
weather_info = Gauge("crows_weather_info", "Current conditions", ["description"])
last_ok = Gauge("crows_source_last_success_timestamp_seconds", "Last successful poll", ["source"])

STATE = {}          # persisted: grades, due_alerted, briefing_date
LAST = {}           # in memory: latest values for the briefing
_sid = {"v": None}
_down_count, _down_alerted = {}, {}


# ---------- helpers ----------
def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def save_state():
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(STATE, f, indent=2)
    os.replace(tmp, STATE_FILE)


def ok(source):
    last_ok.labels(source=source).set(time.time())


def notify(title, message, priority="default", tags=""):
    log.info("ALERT [%s] %s", title, message)
    if not NTFY_TOPIC:
        return
    headers = {"Title": title.encode("ascii", "ignore").decode(), "Priority": priority}
    if tags:
        headers["Tags"] = tags
    try:
        r = requests.post(f"{NTFY_URL}/{NTFY_TOPIC}", data=message.encode("utf-8"), headers=headers, timeout=10)
        r.raise_for_status()
        return True
    except requests.RequestException as e:
        log.warning("ntfy send failed: %s", e)


def track(key, is_up, label):
    """Alert once when something is down for 2 polls in a row, once when it recovers."""
    if is_up:
        _down_count[key] = 0
        if _down_alerted.pop(key, False):
            notify(f"{label} recovered", f"{label} is back up.", "default", "white_check_mark")
    else:
        _down_count[key] = _down_count.get(key, 0) + 1
        if _down_count[key] >= 2 and not _down_alerted.get(key):
            _down_alerted[key] = True
            notify(f"{label} is down", f"{label} stopped responding.", "high", "rotating_light")


# ---------- Pi-hole ----------
def pihole_get(path, params=None):
    for _ in range(2):
        if not _sid["v"]:
            r = requests.post(f"{PIHOLE_URL}/api/auth", json={"password": PIHOLE_PASSWORD}, timeout=10)
            r.raise_for_status()
            _sid["v"] = (r.json().get("session") or {}).get("sid")
        headers = {"sid": _sid["v"]} if _sid["v"] else {}
        r = requests.get(f"{PIHOLE_URL}/api{path}", params=params, headers=headers, timeout=10)
        if r.status_code == 401:
            _sid["v"] = None
            continue
        r.raise_for_status()
        return r.json()
    raise RuntimeError("Pi-hole authentication failed")


def poll_pihole():
    if not PIHOLE_URL:
        return
    try:
        s = pihole_get("/stats/summary")
        pihole_queries.set(s["queries"]["total"])
        pihole_blocked.set(s["queries"]["blocked"])
        pihole_percent.set(s["queries"]["percent_blocked"])
        pihole_domains.set(s["gravity"]["domains_being_blocked"])
        pihole_clients.set(s["clients"]["active"])
        pihole_up.set(1)
        ok("pihole")
        LAST["pihole"] = (s["queries"]["total"], s["queries"]["blocked"], s["queries"]["percent_blocked"])
        up = True
    except Exception as e:
        log.warning("Pi-hole poll failed: %s", e)
        pihole_up.set(0)
        up = False
    track("pihole", up, "Pi-hole")
    if up:
        check_canary()


def check_canary():
    if not CANARY_DOMAIN:
        return
    since = STATE.setdefault("_canary_since", time.time())
    try:
        data = pihole_get("/queries", {"domain": CANARY_DOMAIN, "from": int(since), "length": 50})
    except Exception as e:
        log.warning("canary check failed: %s", e)
        return
    newest, hits = since, []
    for q in data.get("queries", []):
        t = float(q.get("time", 0))
        if t <= since:
            continue
        newest = max(newest, t)
        if re.search(r"GRAVITY|REGEX|DENYLIST|EXTERNAL_BLOCKED", str(q.get("status", ""))):
            hits.append((q.get("client") or {}).get("name") or (q.get("client") or {}).get("ip", "?"))
    STATE["_canary_since"] = newest
    if hits:
        notify("Pi-hole blocked a lookup", f"{CANARY_DOMAIN} was blocked for {', '.join(sorted(set(hits)))} ({len(hits)}x).",
               "high", "no_entry")


# ---------- Pi temperature (SNMP) and nodes ----------
def poll_temp():
    if not (SNMP_HOST and SNMP_OID):
        return
    try:
        out = subprocess.run(["snmpget", "-v2c", "-c", SNMP_COMMUNITY, "-Oqv", SNMP_HOST, SNMP_OID],
                             capture_output=True, text=True, timeout=8)
        m = re.search(r"-?\d+(?:\.\d+)?", out.stdout)
        if out.returncode != 0 or not m:
            raise RuntimeError((out.stderr or out.stdout).strip() or "no numeric value")
        t = float(m.group()) * float(env("PI_TEMP_SCALE", "1"))
        if TEMP_UNIT == "F":
            t = (t - 32) * 5 / 9
        pi_temp.set(t)
        LAST["temp"] = t
        ok("snmp")
        hot = STATE.get("_temp_hot", False)
        if t >= TEMP_ALERT_C and not hot:
            STATE["_temp_hot"] = True
            notify("Pi sensor is hot", f"Pi temperature is {t:.1f} C (limit {TEMP_ALERT_C:.0f} C).", "high", "thermometer")
        elif t < TEMP_ALERT_C - 1 and hot:
            STATE["_temp_hot"] = False
    except Exception as e:
        log.warning("SNMP poll failed: %s", e)


def poll_nodes():
    LAST["nodes_down"] = []
    for item in filter(None, (n.strip() for n in NODES.split(","))):
        name, _, addr = item.partition("=")
        host, _, port = addr.rpartition(":")
        try:
            socket.create_connection((host, int(port)), timeout=3).close()
            up = True
        except (OSError, ValueError):
            up = False
        node_up.labels(node=name).set(1 if up else 0)
        if not up:
            LAST["nodes_down"].append(name)
        track(f"node:{name}", up, f"Node {name}")


# ---------- Canvas (GraphQL) ----------
CANVAS_QUERY = """
query {
  allCourses {
    _id
    name
    state
    enrollmentsConnection { nodes { type state grades { currentScore currentGrade } } }
    assignmentsConnection(first: 100) { nodes { _id name dueAt } }
  }
}
"""


GROUPS_QUERY = """
query {
  allCourses {
    name
    state
    TERM
    assignmentGroupsConnection { nodes { name groupWeight RULES
      assignmentsConnection(first: 200) { nodes { _id name pointsPossible
        submissionsConnection { nodes { score } } } } } }
  }
}
"""
MAX_SCORE_ALERTS = 5
TERM_GRACE_DAYS = float(env("CANVAS_TERM_GRACE_DAYS", "14"))
# Optional: only show courses whose name matches this regex, e.g. CANVAS_COURSE_MATCH=Fall 26|Accounting
COURSE_MATCH = env("CANVAS_COURSE_MATCH")


def _canvas_groups_body():
    """Try the full query (term dates + drop rules); if this Canvas rejects a field, retry without it."""
    tries = [("term { name endAt }", "rules { dropLowest dropHighest }"), ("", "rules { dropLowest dropHighest }"), ("", "")]
    last = None
    for term, rules in tries:
        q = GROUPS_QUERY.replace("TERM", term).replace("RULES", rules)
        r = requests.post(f"{CANVAS_URL}/api/graphql", json={"query": q},
                          headers={"Authorization": f"Bearer {CANVAS_TOKEN}"}, timeout=60)
        r.raise_for_status()
        body = r.json()
        if body.get("data") and not body.get("errors"):
            return body, bool(term), bool(rules)
        last = body.get("errors")
        log.warning("Canvas groups query fell back (term=%s rules=%s): %s", bool(term), bool(rules), str(last)[:200])
    raise RuntimeError(f"Canvas GraphQL error (groups): {last}")


def _current_term(course):
    """Keep a course unless its term ended more than TERM_GRACE_DAYS ago."""
    end = ((course.get("term") or {}).get("endAt"))
    if not end:
        return True
    ended = datetime.fromisoformat(end.replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - ended).total_seconds() < TERM_GRACE_DAYS * 86400


def estimate_course(groups):
    """Canvas math: per group, earned/possible over GRADED items only, after the group's drop-lowest /
    drop-highest rules; then weighted by group weight and re-scaled over groups that have graded work
    (an untaken final is left out, not counted as 0). No group weights -> total points."""
    weighted, got_all, pts_all = [], 0.0, 0.0
    for g in groups:
        items = []
        for a in (g.get("assignmentsConnection") or {}).get("nodes") or []:
            pp = float(a.get("pointsPossible") or 0)
            for sub in (a.get("submissionsConnection") or {}).get("nodes") or []:
                if sub.get("score") is not None:
                    items.append((float(sub["score"]), pp))
        rules = g.get("rules") or {}
        lo, hi = int(rules.get("dropLowest") or 0), int(rules.get("dropHighest") or 0)
        if (lo or hi) and len(items) > lo + hi:
            items.sort(key=lambda x: (x[0] / x[1]) if x[1] else float("inf"))
            items = items[lo:len(items) - hi]
        got = sum(i[0] for i in items); pts = sum(i[1] for i in items)
        got_all += got; pts_all += pts
        if pts > 0:
            weighted.append((float(g.get("groupWeight") or 0), got / pts))
    total_w = sum(w for w, _ in weighted)
    if total_w > 0:
        return round(100 * sum(w * r for w, r in weighted) / total_w, 2)
    return round(100 * got_all / pts_all, 2) if pts_all else None


def poll_canvas_estimates():
    body, has_term, has_rules = _canvas_groups_body()
    LAST["estimate_features"] = {"term_filter": has_term, "drop_rules": has_rules}
    course_estimate.clear()
    first_run = "scored" not in STATE
    old_scored, new_scored, est, alerts = STATE.get("scored", {}), {}, {}, []
    for c in body["data"].get("allCourses") or []:
        if c.get("state") != "available" or not _current_term(c):
            continue
        if COURSE_MATCH and not re.search(COURSE_MATCH, c["name"], re.I):
            continue
        groups = (c.get("assignmentGroupsConnection") or {}).get("nodes") or []
        e = estimate_course(groups)
        if e is not None:
            course_estimate.labels(course=c["name"]).set(e)
            est[c["name"]] = e
        for g in groups:
            for a in (g.get("assignmentsConnection") or {}).get("nodes") or []:
                for sub in (a.get("submissionsConnection") or {}).get("nodes") or []:
                    if sub.get("score") is None:
                        continue
                    key = a["_id"]
                    new_scored[key] = sub["score"]
                    if not first_run and old_scored.get(key) != sub["score"]:
                        pp = a.get("pointsPossible")
                        alerts.append(f"{a['name']} ({c['name']}): {sub['score']:g}" + (f"/{pp:g}" if pp else ""))
    for msg in alerts[:MAX_SCORE_ALERTS]:
        notify("New score posted", msg, "default", "memo")
    if len(alerts) > MAX_SCORE_ALERTS:
        notify("New scores posted", f"{len(alerts) - MAX_SCORE_ALERTS} more scores changed.", "default", "memo")
    STATE["scored"] = new_scored
    LAST["estimates"] = est
    save_state()


def poll_canvas():
    if not (CANVAS_URL and CANVAS_TOKEN):
        return
    r = requests.post(f"{CANVAS_URL}/api/graphql", json={"query": CANVAS_QUERY},
                      headers={"Authorization": f"Bearer {CANVAS_TOKEN}"}, timeout=30)
    r.raise_for_status()
    body = r.json()
    if not body.get("data"):
        raise RuntimeError(f"Canvas GraphQL error: {body.get('errors')}")
    STATE["grades"] = load_state().get("grades", {})  # pick up --demo-grade edits
    STATE["due_alerted"] = sorted(set(STATE.get("due_alerted", [])) | set(load_state().get("due_alerted", [])))
    old_grades, new_grades, due_list = STATE["grades"], {}, []
    course_grade.clear()
    assignment_due.clear()
    now = datetime.now(timezone.utc)
    for c in body["data"].get("allCourses") or []:
        if c.get("state") != "available":
            continue
        cname = c["name"]
        score = None
        for e in (c.get("enrollmentsConnection") or {}).get("nodes", []):
            if e.get("type") not in (None, "StudentEnrollment"):
                continue
            g = e.get("grades") or {}
            if e.get("state") == "active" and g.get("currentScore") is not None:
                score = round(float(g["currentScore"]), 2)
                break
        if score is not None:
            course_grade.labels(course=cname).set(score)
            new_grades[cname] = score
            if cname in old_grades and abs(old_grades[cname] - score) >= 0.01:
                notify("Grade changed", f"{cname}: {old_grades[cname]}% -> {score}%", "high", "memo")
        for a in (c.get("assignmentsConnection") or {}).get("nodes", []):
            if not a.get("dueAt"):
                continue
            due = datetime.fromisoformat(a["dueAt"].replace("Z", "+00:00"))
            hours = (due - now).total_seconds() / 3600
            if -24 <= hours <= 24 * 14:
                assignment_due.labels(course=cname, name=a["name"]).set(due.timestamp())
                due_list.append((hours, cname, a["name"]))
            key = f"{a['_id']}@{a['dueAt']}"
            if 0 < hours <= DUE_ALERT_HOURS and key not in STATE.setdefault("due_alerted", []):
                STATE["due_alerted"].append(key)
                notify("Assignment due soon", f"{a['name']} ({cname}) is due in {hours:.0f} h.", "high", "alarm_clock")
    STATE["grades"] = new_grades
    LAST["grades"], LAST["due"] = new_grades, sorted(due_list)
    save_state()
    ok("canvas")
    try:
        poll_canvas_estimates()
    except Exception as e:
        log.warning("Canvas grade estimate failed (official grades still work): %s", e)


# ---------- weather ----------
def poll_weather():
    if not WEATHER_KEY:
        return
    r = requests.get(WEATHER_URL, params={"q": WEATHER_CITY, "units": "imperial", "appid": WEATHER_KEY}, timeout=10)
    r.raise_for_status()
    j = r.json()
    desc = j["weather"][0]["description"]
    weather_temp.set(j["main"]["temp"])
    weather_feels.set(j["main"]["feels_like"])
    weather_info.clear()
    weather_info.labels(description=desc).set(1)
    LAST["weather"] = (j["main"]["temp"], desc)
    ok("weather")


# ---------- morning briefing ----------
def maybe_briefing(force=False):
    now = datetime.now()
    hh, mm = (int(x) for x in BRIEFING_AT.split(":"))
    today = now.strftime("%Y-%m-%d")
    if not force and (STATE.get("briefing_date") == today or (now.hour, now.minute) < (hh, mm)):
        return
    lines = []
    if "weather" in LAST:
        lines.append(f"Athens: {LAST['weather'][0]:.0f} F, {LAST['weather'][1]}")
    if "pihole" in LAST:
        q, b, p = LAST["pihole"]
        lines.append(f"Pi-hole: {b} of {q} lookups blocked ({p:.1f}%)")
    if "temp" in LAST:
        lines.append(f"Pi temperature: {LAST['temp']:.1f} C")
    lines.append("Down: " + (", ".join(LAST.get("nodes_down", [])) or "nothing"))
    if LAST.get("grades"):
        lines.append("Grades: " + "; ".join(f"{k} {v}%" for k, v in LAST["grades"].items()))
    extra = {k: v for k, v in LAST.get("estimates", {}).items() if k not in LAST.get("grades", {})}
    if extra:
        lines.append("Estimated: " + "; ".join(f"{k.split(':')[0]} ~{v:.1f}%" for k, v in extra.items()))
    soon = [d for d in LAST.get("due", []) if 0 < d[0] <= 48]
    lines.append("Due in 48 h: " + ("; ".join(f"{n} ({c}, {h:.0f} h)" for h, c, n in soon) or "nothing"))
    notify("Crow's Nest morning briefing", "\n".join(lines), "default", "crow")
    STATE["briefing_date"] = today
    save_state()


# ---------- demo helpers ----------
def demo_grade():
    g = load_state().get("grades", {})
    if not g:
        sys.exit("No grades stored yet. Wait for the first Canvas poll and check CANVAS_URL / CANVAS_TOKEN.")
    course = sorted(g)[0]
    s = load_state()
    s["grades"][course] = round(g[course] - 5, 2)
    with open(STATE_FILE, "w") as f:
        json.dump(s, f, indent=2)
    open(FORCE_CANVAS, "w").close()
    print(f"Faked an old grade for {course}; the collector will report the change on its next tick.")


def safe(fn, *a):
    try:
        fn(*a)
    except Exception as e:
        log.warning("%s failed: %s", fn.__name__, e)


def run_test(name):
    """One source at a time, printed for the documentation. Secrets are never printed."""
    STATE.update(load_state())
    needs = {"pihole": ["PIHOLE_URL", "PIHOLE_PASSWORD", "CANARY_DOMAIN"],
             "snmp": ["PI_SNMP_HOST", "PI_SNMP_COMMUNITY", "PI_SNMP_OID"],
             "nodes": ["NODES"], "canvas": ["CANVAS_URL", "CANVAS_TOKEN"],
             "weather": ["OPENWEATHER_KEY", "WEATHER_CITY"], "ntfy": ["NTFY_URL", "NTFY_TOPIC"]}
    if name not in needs:
        sys.exit("usage: collector.py --test pihole|snmp|nodes|canvas|weather|ntfy|all")
    print(f"== test {name} ==")
    for v in needs[name]:
        print(f"  {v}: {'set' if env(v) else ('default' if v in ('WEATHER_CITY', 'NTFY_URL') else 'EMPTY')}")
    if name == "ntfy":
        if not NTFY_TOPIC:
            return print("  result: NTFY_TOPIC is empty in .env")
        sent = notify("Crow's Nest test", "If this is on your phone, the ntfy alert path works.", "default", "bell")
        print("  result:", "SENT - check the phone" if sent else "FAILED (see warning above)")
        return
    fn = {"pihole": poll_pihole, "snmp": poll_temp, "nodes": poll_nodes,
          "canvas": poll_canvas, "weather": poll_weather}[name]
    try:
        fn()
    except Exception as e:
        log.error("%s test failed: %s", name, e)
    show = {"pihole": ["pihole"], "snmp": ["temp"], "nodes": ["nodes_down"],
            "canvas": ["grades", "estimates", "estimate_features", "due"], "weather": ["weather"]}[name]
    for k in show:
        val = LAST.get(k, "(no value - see warnings above)")
        if k == "due" and isinstance(val, list):
            val = [f"{h:.0f} h | {c} | {n}" for h, c, n in val[:10]]
        print(f"  {k}: {json.dumps(val, default=str, indent=2)}")
    if name == "nodes":
        for item in filter(None, (n.strip() for n in NODES.split(","))):
            nm = item.partition("=")[0]
            print(f"  {item}: {'DOWN' if nm in LAST.get('nodes_down', []) else 'up'}")


def main():
    if "--test" in sys.argv:
        i = sys.argv.index("--test")
        target = sys.argv[i + 1] if len(sys.argv) > i + 1 else ""
        for t in (["pihole", "snmp", "nodes", "canvas", "weather"] if target == "all" else [target]):
            run_test(t)
        return
    if "--demo-grade" in sys.argv:
        return demo_grade()
    if "--demo-briefing" in sys.argv:
        os.makedirs(DATA_DIR, exist_ok=True)
        open(FORCE_BRIEFING, "w").close()
        return print("Briefing queued.")
    start_http_server(8000)
    STATE.update(load_state())
    last = {"pi": 0, "canvas": 0, "weather": 0}
    log.info("Crow's Nest collector started")
    while True:
        now = time.time()
        if now - last["pi"] >= PI_EVERY:
            last["pi"] = now
            safe(poll_pihole)
            safe(poll_temp)
            safe(poll_nodes)
        if os.path.exists(FORCE_CANVAS) or now - last["canvas"] >= CANVAS_EVERY:
            last["canvas"] = now
            if os.path.exists(FORCE_CANVAS):
                os.remove(FORCE_CANVAS)
            safe(poll_canvas)
        if now - last["weather"] >= WEATHER_EVERY:
            last["weather"] = now
            safe(poll_weather)
        forced = os.path.exists(FORCE_BRIEFING)
        if forced:
            os.remove(FORCE_BRIEFING)
        safe(maybe_briefing, forced)
        time.sleep(TICK)


if __name__ == "__main__":
    main()
