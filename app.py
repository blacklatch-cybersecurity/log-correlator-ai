# app.py
import json
import time
from flask import Flask, render_template, jsonify
import pandas as pd
import os

# import your existing correlator loader - ensure correlator.load_logs() exists
import correlator

app = Flask(__name__, template_folder="app/templates", static_folder="app/static")

# Simple MITRE rules (extend as needed)
MITRE_RULES = {
    "suspicious-dns": "T1071.004",
    "bruteforce-ssh": "T1110",
    "port-scan": "T1595",
    "large-upload": "T1041",
    "service-install": "T1543",
    "scheduled-task": "T1053",
    "powershell-enc": "T1059.001",
    "archive-upload": "T1537"
}

SEVERITY_MAP = {
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0
}

def map_event_to_mitre(event_text: str):
    et = str(event_text).lower()
    for k, mitre in MITRE_RULES.items():
        if k in et or k.replace("-", " ") in et:
            return mitre, k
    return "T1000", "unknown"  # fallback


def normalize_ts(ts):
    # accept timestamp or fallback to now
    try:
        return int(pd.to_datetime(ts).timestamp() * 1000)
    except Exception:
        return int(time.time() * 1000)


def build_graph():
    # loads four logs; correlator.load_logs must be implemented
    fw, sys, ids, auth = correlator.load_logs()

    nodes = {}
    edges = []
    items = []  # timeline items

    def add_node(node_id, label=None, kind="ip", severity="info"):
        if node_id is None:
            return
        if node_id not in nodes:
            nodes[node_id] = {
                "id": node_id,
                "label": label or str(node_id),
                "kind": kind,
                "severity": severity
            }

    # Firewall logs
    if not fw.empty:
        for _, r in fw.iterrows():
            src = r.get("source_ip") or r.get("src") or "fw-src"
            dst = r.get("dest_ip") or r.get("dst") or "fw-dst"
            e_time = normalize_ts(r.get("ts") or r.get("time") or r.get("timestamp"))
            sev = r.get("severity", "info")
            mitre, rule = map_event_to_mitre(r.get("event", r.get("msg", "")))
            add_node(src, label=src, kind="ip", severity=sev)
            add_node(dst, label=dst, kind="ip", severity=sev)
            edges.append({
                "from": src, "to": dst, "label": r.get("event","fw"), "severity": sev, "mitre": mitre
            })
            items.append({"id": f"fw-{_}", "content": f"FW {rule}", "start": e_time, "severity": sev, "node": src})

    # IDS logs
    if not ids.empty:
        for _, r in ids.iterrows():
            src = r.get("src_ip") or r.get("source_ip") or "ids-src"
            e_time = normalize_ts(r.get("ts") or r.get("time") or r.get("timestamp"))
            sev = r.get("severity", "medium")
            mitre, rule = map_event_to_mitre(r.get("alert", r.get("event", "")))
            add_node(src, label=src, kind="ip", severity=sev)
            attack_node = f"attack-{_}"
            add_node(attack_node, label=mitre, kind="attack", severity=sev)
            edges.append({"from": src, "to": attack_node, "label": r.get("alert","ids"), "severity": sev, "mitre": mitre})
            items.append({"id": f"ids-{_}", "content": f"IDS {rule}", "start": e_time, "severity": sev, "node": src})

    # Syslog (processes)
    if not sys.empty:
        for _, r in sys.iterrows():
            proc = r.get("process") or r.get("proc") or f"proc-{_}"
            e_time = normalize_ts(r.get("ts") or r.get("time") or r.get("timestamp"))
            sev = r.get("severity", "low")
            add_node(proc, label=proc, kind="process", severity=sev)
            items.append({"id": f"sys-{_}", "content": f"Proc {proc}", "start": e_time, "severity": sev, "node": proc})

    # Auth logs
    if not auth.empty:
        for _, r in auth.iterrows():
            user = r.get("user") or r.get("username") or f"user-{_}"
            e_time = normalize_ts(r.get("ts") or r.get("time") or r.get("timestamp"))
            status = r.get("status") or r.get("result") or "unknown"
            sev = "medium" if status and "fail" in str(status).lower() else "low"
            add_node(user, label=user, kind="user", severity=sev)
            items.append({"id": f"auth-{_}", "content": f"Auth {status}", "start": e_time, "severity": sev, "node": user})

    # Convert nodes dict → list and ensure unique
    node_list = []
    for n in nodes.values():
        node_list.append({
            "id": n["id"],
            "label": n["label"],
            "group": n["kind"],
            "severity": n["severity"]
        })

    return {"nodes": node_list, "edges": edges, "items": items}


@app.route("/")
def index():
    return render_template("graph.html")


@app.route("/api/graph")
def api_graph():
    g = build_graph()
    # return timeline + graph
    return jsonify(g)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9100)
