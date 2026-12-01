"""Train the Random Forest used by the live demo page and export it as model_full.json (pure-Python inference).

Usage:  python ml/train_demo_model.py sessions.csv [out.json]

IMPORTANT: this model sees POST-LOGIN behaviour (commands, downloads, tunnels), which is exactly what defines the
rule-based labels, so it re-learns the rules (hold-out score ~1.0 is circular). It is a DEMO model for the
live page only. The thesis results use only pre-command features (see src/honeypot_ml.py)."""
import json, sys
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import accuracy_score, f1_score

FEATS = ["n_login_attempts", "login_success", "n_commands", "n_unique_commands", "has_recon", "has_download_cmd",
         "has_persistence", "has_exec", "has_miner", "n_file_downloads", "n_file_uploads", "n_tunnel_requests"]

def label(r):  # same rules as the thesis
    if r.n_login_attempts == 0: return "scan_only"
    if not r.login_success: return "brute_force"
    if r.has_download_cmd or r.has_persistence or r.has_exec or r.has_miner or r.n_file_downloads or r.n_file_uploads: return "malware_dropper"
    if r.n_tunnel_requests > 0: return "tunnel_abuse"
    if r.n_commands > 0: return "shell_recon"
    return "credential_check"

def export(rf, feats, path):
    trees = []
    for est in rf.estimators_:
        t = est.tree_; v = t.value[:, 0, :]; v = v / v.sum(axis=1, keepdims=True)
        leaf = t.children_left == -1
        trees.append({"l": t.children_left.tolist(), "r": t.children_right.tolist(), "f": t.feature.tolist(),
                      "t": [round(float(x), 6) for x in t.threshold],
                      "v": [[round(float(p), 4) for p in v[i]] if leaf[i] else None for i in range(t.node_count)]})
    json.dump({"feats": feats, "classes": [str(c) for c in rf.classes_], "trees": trees}, open(path, "w"), separators=(",", ":"))

if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "sessions.csv"; out = sys.argv[2] if len(sys.argv) > 2 else "model_full.json"
    df = pd.read_csv(src)
    if "label" not in df.columns: df["label"] = df.apply(label, axis=1)
    X = df[FEATS].fillna(0).astype(float).clip(lower=0, upper=1e5); y = df["label"].values
    grp = df["src_ip"] if df["src_ip"].nunique() > 5 else pd.Series(np.arange(len(df)))
    tr, te = next(GroupShuffleSplit(1, test_size=.2, random_state=42).split(X, y, groups=grp))
    rf = RandomForestClassifier(n_estimators=100, max_depth=6, class_weight="balanced", n_jobs=-1, random_state=42).fit(X.iloc[tr], y[tr])
    p = rf.predict(X.iloc[te]); print(f"hold-out accuracy={accuracy_score(y[te], p):.3f} macro-F1={f1_score(y[te], p, average='macro'):.3f}  (circular, demo only)")
    rf.fit(X, y); export(rf, FEATS, out); print("saved", out, "| classes:", list(rf.classes_))
