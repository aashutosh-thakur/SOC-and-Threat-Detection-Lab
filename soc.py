"""Replay lab evidence or process a Wazuh alert stream, one JSON object per line."""
import argparse
import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def scenario():
    start = datetime.now(timezone.utc) - timedelta(seconds=30)
    for i, kind in enumerate(["firewall_pass", "ssh_burst"] + ["auth_failure"] * 5 + ["sudo_root"]):
        yield {"timestamp": (start + timedelta(seconds=i)).isoformat(), "action": kind,
               "host": "linux-01", "source_ip": "192.0.2.45" if i < 7 else "",
               "sensor": ["pfSense", "Snort"][i] if i < 2 else "Wazuh",
               "user": "analyst" if i >= 2 else "", "simulation": True}


def normalize(row):
    if "action" in row:
        return dict(row)
    groups = row.get("rule", {}).get("groups", [])
    action = "wazuh_alert"
    if "sshd" in groups and "authentication_failed" in groups:
        action = "auth_failure"
    elif "sudo" in groups and row.get("data", {}).get("dstuser") == "root" and "COMMAND=" in row.get("full_log", ""):
        action = "sudo_root"
    return {"timestamp": row["timestamp"], "action": action, "sensor": "Wazuh",
            "host": row["agent"]["name"], "source_ip": row.get("data", {}).get("srcip", ""),
            "user": row.get("data", {}).get("srcuser", ""), "rule_id": row["rule"]["id"]}


def correlate(rows, indicators):
    failures = defaultdict(deque)
    for row in rows:
        event = normalize(row)
        when = datetime.fromisoformat(event["timestamp"]).timestamp()
        ip = event.get("source_ip")
        event["finding"] = "telemetry"
        if event["action"] == "auth_failure" and ip:
            hits = failures[ip, event["host"]]
            while hits and hits[0] < when - 60:
                hits.popleft()
            hits.append(when)
            if len(hits) >= 5:
                event["finding"] = "suspected_brute_force"
                event["failure_count"] = len(hits)
        elif event["action"] == "sudo_root":
            event["finding"] = "privileged_execution"
        elif event["action"] == "ssh_burst":
            event["finding"] = "ssh_connection_burst"
        if ip in indicators:
            event["misp_event_id"] = indicators[ip]
        yield event


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdin", action="store_true")
    parser.add_argument("--feed", type=Path, default=ROOT / "sample-misp.json")
    args = parser.parse_args()
    attrs = json.loads(args.feed.read_text(encoding="utf-8"))["response"]["Attribute"]
    intel = {a["value"]: str(a["event_id"]) for a in attrs if a["type"] == "ip-src"
             and a.get("to_ids") in (True, "1") and a.get("deleted", False) in (False, "0")}
    rows = (json.loads(line) for line in sys.stdin if line.strip()) if args.stdin else scenario()
    for event in correlate(rows, intel):
        print(json.dumps(event), flush=True)
