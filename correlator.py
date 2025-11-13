# correlator.py (snippet)
import pandas as pd

def parse_firewall():
    # your existing parser — return DataFrame with columns: source_ip,dest_ip,ts,event,severity
    try:
        # example: read CSV if present
        return pd.read_csv("data/firewall.csv")
    except Exception:
        return pd.DataFrame()

def parse_syslog():
    try:
        return pd.read_csv("data/syslog.csv")
    except Exception:
        return pd.DataFrame()

def parse_ids():
    try:
        return pd.read_csv("data/ids.csv")
    except Exception:
        return pd.DataFrame()

def parse_auth():
    try:
        return pd.read_csv("data/auth.csv")
    except Exception:
        return pd.DataFrame()

def load_logs():
    fw = parse_firewall()
    sys = parse_syslog()
    ids = parse_ids()
    auth = parse_auth()
    return fw, sys, ids, auth
