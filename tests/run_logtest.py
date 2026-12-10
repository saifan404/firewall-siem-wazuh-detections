#!/usr/bin/env python3
"""Run tests/samples/*.log through a Wazuh manager and check which rule fires.

Each sample line is "EXPECTED | <raw log>". EXPECTED is a rule ID, "-" (don't
care), or @window-pa / @window-fgt for the change-window rules, whose result
depends on the manager clock. Lines starting with "#" are comments.

Syslog samples go through wazuh-logtest; each file is its own logtest session,
so frequency rules start from zero. Files with "# location: EventChannel" hold
Windows events: wazuh-logtest cannot decode those, so they are injected into
the manager's analysis queue as an agent would send them, and the rule IDs are
read back from alerts.json (every expected rule in them is level 3 or above).

Usage: python3 tests/run_logtest.py [container]   (default container: wazuh-test)
"""
import json
import pathlib
import re
import subprocess
import sys
import time

SAMPLES = pathlib.Path(__file__).parent / "samples"
CONTAINER = sys.argv[1] if len(sys.argv) > 1 else "wazuh-test"
WINDOW_RULES = {"@window-pa": {"100140", "100141"}, "@window-fgt": {"100142", "100143"}}
ALERTS = "/var/ossec/logs/alerts/alerts.json"
INJECT = """
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.connect("/var/ossec/queue/sockets/queue")
for line in sys.stdin.read().splitlines():
    s.send(("f:EventChannel:" + line).encode())
"""


def dexec(*args, stdin=None):
    return subprocess.run(["docker", "exec", "-i", CONTAINER, *args], input=stdin,
                          capture_output=True, text=True, check=True)


def outside_change_window() -> bool:
    """Mirror rules 100140-100143: Mon-Fri 10:00-16:00 manager time is inside."""
    weekday, hhmm = map(int, dexec("date", "+%u %H%M").stdout.split())
    return weekday >= 6 or not 1000 <= hhmm < 1600


def logtest(lines):
    """Return the fired rule ID (or None) for each syslog line, in order."""
    # wazuh-logtest writes its results to stderr
    out = dexec("/var/ossec/bin/wazuh-logtest", stdin="\n".join(lines) + "\n").stderr
    results = []
    for block in out.split("**Phase 1:")[1:]:
        m = re.search(r"\*\*Phase 3:.*?\n\s*id: '(\d+)'", block, re.DOTALL)
        results.append(m.group(1) if m else None)
    return results


def inject_eventchannel(lines):
    """Send Windows events to analysisd one at a time and return each alert's rule ID.

    One at a time because alerts.json does not keep send order for a burst.
    """
    rules = []
    for line in lines:
        start = int(dexec("bash", "-c", f"wc -l < {ALERTS}").stdout)
        dexec("/var/ossec/framework/python/bin/python3", "-c", INJECT, stdin=line)
        rule = None
        for _ in range(20):
            time.sleep(1)
            new = [json.loads(a) for a in dexec("tail", "-n", f"+{start + 1}", ALERTS).stdout.splitlines()]
            hits = [a["rule"]["id"] for a in new if a.get("location") == "EventChannel"]
            if hits:
                rule = hits[0]
                break
        rules.append(rule)
    return rules


def main() -> int:
    outside = outside_change_window()
    failures = checked = 0
    for path in sorted(SAMPLES.glob("*.log")):
        location, expected, logs = None, [], []
        for raw in path.read_text().splitlines():
            if raw.startswith("# location:"):
                location = raw.split(":", 1)[1].strip()
            if not raw.strip() or raw.startswith("#"):
                continue
            exp, log = raw.split(" | ", 1)
            expected.append(exp)
            logs.append(log)
        got = inject_eventchannel(logs) if location == "EventChannel" else logtest(logs)
        file_failures = 0
        if len(got) != len(logs):
            print(f"FAIL {path.name}: sent {len(logs)} events, got {len(got)} results")
            file_failures += 1
        for n, (exp, rule) in enumerate(zip(expected, got), 1):
            if exp == "-":
                continue
            checked += 1
            if exp in WINDOW_RULES:
                ok = (rule in WINDOW_RULES[exp]) == outside
                exp = f"{'one of' if outside else 'none of'} {sorted(WINDOW_RULES[exp])}"
            else:
                ok = rule == exp
            if not ok:
                file_failures += 1
                print(f"FAIL {path.name} event {n}: expected {exp}, got {rule}")
        print(f"{'ok  ' if not file_failures else 'FAIL'} {path.name}: {' '.join(map(str, got))}")
        failures += file_failures
    print(f"\n{checked} checks, {failures} failures "
          f"(manager clock is {'outside' if outside else 'inside'} the change window)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
