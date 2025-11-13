# app.py
from flask import Flask, render_template, jsonify, request
import correlator, graph_builder
import joblib, os, json
import pandas as pd
from datetime import datetime
import networkx as nx
import plotly.graph_objects as go
from networkx.readwrite import json_graph

app = Flask(__name__)

MODEL_FILE = "model.bin"

def ensure_model():
    if not os.path.exists(MODEL_FILE):
        fw, sys, ids, auth = correlator.load_logs()
        df = correlator.make_feature_table(fw, sys, ids, auth)
        model = correlator.train_and_save(df)
    else:
        model = joblib.load(MODEL_FILE)
    return model

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/anomalies")
def api_anomalies():
    model = ensure_model()
    fw, sys, ids, auth = correlator.load_logs()
    df = correlator.make_feature_table(fw, sys, ids, auth)
    out = correlator.detect(model, df)
    anomalies = out[out["anomaly"] == -1].sort_values("ts", ascending=False)
    # include mitre mapping for each
    anomalies["mitre"] = anomalies["event"].apply(lambda x: graph_builder.map_event_to_mitre(x))
    results = anomalies[["ts","source","src_ip","dst_ip","event","score","mitre"]].to_dict(orient="records")
    # convert timestamps to string for JSON
    for r in results:
        if isinstance(r["ts"], (pd.Timestamp,)):
            r["ts"] = r["ts"].isoformat()
    return jsonify(results)
    
@app.route("/graph")
def graph():
    fw, sys, ids, auth = correlator.load_logs()

    # If all logs empty → show empty graph page
    if fw.empty and sys.empty and ids.empty and auth.empty:
        return render_template("graph.html", nodes=[], edges=[])

    nodes = set()
    edges = []

    # Firewall
    if not fw.empty:
        for _, row in fw.iterrows():
            s = row.get("source_ip", "unknown")
            d = row.get("dest_ip", "unknown")
            nodes.add(s)
            nodes.add(d)
            edges.append((s, d))

    # Syslog
    if not sys.empty:
        for _, row in sys.iterrows():
            p = row.get("process", "proc")
            nodes.add(p)

    # IDS alerts
    if not ids.empty:
        for _, row in ids.iterrows():
            atk = row.get("attack", "attack")
            src = row.get("src_ip", "unknown")
            nodes.add(src)
            nodes.add(atk)
            edges.append((src, atk))

    # Auth logs
    if not auth.empty:
        for _, row in auth.iterrows():
            usr = row.get("user", "user")
            status = row.get("status", "status")
            nodes.add(usr)
            nodes.add(status)
            edges.append((usr, status))

    return render_template("graph.html", nodes=list(nodes), edges=edges)

if __name__ == "__main__":
    # app.run(debug=True, host="0.0.0.0", port=9100)
    app.run(host="0.0.0.0", port=9100)
