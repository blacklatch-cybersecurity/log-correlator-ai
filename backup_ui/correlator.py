def train_and_save(df):
    # only keep numeric columns
    feature_cols = [c for c in df.columns if df[c].dtype != object and c not in ["ts"]]
    X = df[feature_cols].fillna(0)

    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(X)

    joblib.dump(model, MODEL_FILE)
    return model


def detect(model, df):
    feature_cols = [c for c in df.columns if df[c].dtype != object and c not in ["ts"]]
    X = df[feature_cols].fillna(0)

    df["score"] = model.decision_function(X)
    df["anomaly"] = model.predict(X)  # -1 anomaly, 1 normal
    df["summary"] = df.apply(
        lambda r: f"{r['ts']} | {r['source']} | {r['event']}", axis=1
    )
    return df

def load_logs():
    """Load all four log types and return them."""
    fw = parse_firewall()
    sys = parse_syslog()
    ids = parse_ids()
    auth = parse_auth()
    return fw, sys, ids, auth
