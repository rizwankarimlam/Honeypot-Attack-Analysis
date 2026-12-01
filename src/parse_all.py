"""
parse_all.py - parses every CyberLab file one by one (memory-safe) and merges them into ONE sessions.csv

Run (from the folder that contains cyberlab_data):
    python parse_all.py
Needs: pandas  (pip install pandas)
Keep cowrie_parser.py in the SAME folder as this script.
"""
import glob, os, sys
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cowrie_parser import parse

DATA = sys.argv[1] if len(sys.argv) > 1 else "cyberlab_data"
OUT = sys.argv[2] if len(sys.argv) > 2 else "sessions.csv"
files = sorted(glob.glob(os.path.join(DATA, "*.json.gz")) + glob.glob(os.path.join(DATA, "*.json")))
if not files: sys.exit(f"No files found in '{DATA}'. Run this from the folder that contains {DATA}.")

parts, report = [], []
for f in files:
    print("parsing", os.path.basename(f), "...", flush=True)
    d = parse([f])
    d["source_file"] = os.path.basename(f)
    parts.append(d); report.append((os.path.basename(f), len(d)))

df = pd.concat(parts, ignore_index=True)
df = df.drop_duplicates(subset=["session"])                       # same session id in two files -> keep one
df = df.sort_values("start").reset_index(drop=True)
df["ip_prior_sessions"] = df.groupby("src_ip").cumcount()         # recompute across ALL days (no look-ahead)
df.to_csv(OUT, index=False)

print("\n==== SESSIONS PER FILE ====")
for n, k in report: print(f"{n:32s} {k:8d}")
print(f"\nTOTAL sessions: {len(df)}   unique IPs: {df.src_ip.nunique()}   sensors-days: {len(files)}")
print("time range:", df.start.min(), "->", df.start.max())
print(f"login success: {int(df.login_success.sum())}  | with commands: {int((df.n_commands>0).sum())} | "
      f"file downloads: {int((df.n_file_downloads>0).sum())} | tunnels: {int((df.n_tunnel_requests>0).sum())}")
vc = df.src_ip.value_counts()
print(f"top-1 IP share {100*vc.iloc[0]/len(df):.1f}%  | top-5 share {100*vc.head(5).sum()/len(df):.1f}%")
print(f"\nSaved -> {OUT}")
