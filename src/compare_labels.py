"""Compare two parsed session tables (old parser vs fixed parser) and show how labels change.
Usage: python compare_labels.py sessions_old.csv sessions.csv"""
import sys
import pandas as pd

def label(r):
    if r.n_login_attempts == 0: return "scan_only"
    if not r.login_success: return "brute_force"
    if r.has_download_cmd or r.has_persistence or r.has_exec or r.has_miner or r.n_file_downloads or r.n_file_uploads:
        return "malware_dropper"
    if r.n_tunnel_requests > 0: return "tunnel_abuse"
    if r.n_commands > 0: return "shell_recon"
    return "credential_check"

cols = ["session", "n_login_attempts", "login_success", "has_download_cmd", "has_persistence", "has_exec",
        "has_miner", "n_file_downloads", "n_file_uploads", "n_tunnel_requests", "n_commands", "duration"]
a = pd.read_csv(sys.argv[1], usecols=cols); b = pd.read_csv(sys.argv[2], usecols=cols)
a["label"] = a.apply(label, axis=1); b["label"] = b.apply(label, axis=1)
m = a.merge(b, on="session", suffixes=("_old", "_new"))
print("sessions compared:", len(m), "(old:", len(a), "new:", len(b), ")")
print("has_persistence changed:", int((m.has_persistence_old != m.has_persistence_new).sum()))
print("label changed         :", int((m.label_old != m.label_new).sum()))
print("duration: old mean %.2f s, new mean %.2f s" % (m.duration_old.mean(), m.duration_new.mean()))
print("\nLabel counts old vs new:")
print(pd.concat([m.label_old.value_counts().rename("old"), m.label_new.value_counts().rename("new")], axis=1).fillna(0).astype(int))
ch = m[m.label_old != m.label_new]
if len(ch):
    print("\nChanged labels (old -> new):")
    print(ch.groupby(["label_old", "label_new"]).size())
