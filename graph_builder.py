# graph_builder.py
import networkx as nx
import pandas as pd
import os
from datetime import datetime

MITRE_FILE = os.path.join("data", "mitre_mapping.csv")

def load_mitre():
    if not os.path.exists(MITRE_FILE):
        return pd.DataFrame(columns=["technique_id","technique_name","example_signals"])
    return pd.read_csv(MITRE_FILE)

def map_event_to_mitre(event_text):
    # simple keyword mapping using the CSV patterns (pipe-separated)
    mitre = load_mitre()
    matched = []
    for _, row in mitre.iterrows():
        pattern = str(row["example_signals"])
        for token in pattern.split("|"):
            if token.strip().lower() in str(event_text).lower():
                matched.append((row["technique_id"], row["technique_name"]))
                break
    return matched

def build_graph(df):
    # df expected to have columns: ts, source, src_ip, dst_ip, event, anomaly
    G = nx.DiGraph()
    for _, r in df.iterrows():
        node_id = f"{r['ts']}_{_}"
        G.add_node(node_id, ts=str(r["ts"]), src=r["src_ip"], dst=r["dst_ip"], event=r["event"], anomaly=int(r["anomaly"]))
        # add edges by src_ip -> dst_ip (if both present)
        if r["src_ip"] and r["dst_ip"]:
            G.add_edge(r["src_ip"], r["dst_ip"], event=r["event"], ts=str(r["ts"]))
    # Also attach MITRE mapping as node attribute
    for n in G.nodes():
        ev = G.nodes[n].get("event","")
        G.nodes[n]["mitre"] = map_event_to_mitre(ev)
    return G
