"""
honeypot_ml.py - ML analysis of per-session Cowrie data (output of cowrie_parser.py).

NOTE: cross-validation is GROUPED BY SOURCE IP - a few IPs produce many sessions, so a random split would leak.
TASK A (supervised, "early detection"): predict the FINAL severity class of a session using ONLY information
        available BEFORE any command is typed (login behaviour, timing, client fingerprint, IP history, hour).
        Post-login fields (login_success, commands, downloads, duration) are deliberately EXCLUDED from the features
        because they define the label -> using them would be circular (the model would just re-learn our rules).
TASK B (unsupervised): cluster sessions by full behaviour (K-Means) to discover attacker profiles - needs no labels.

Usage: python honeypot_ml.py sessions.csv outdir [max_rows_for_quick_test]
"""
import sys, json, warnings; warnings.filterwarnings("ignore")
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt, seaborn as sns
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.svm import SVC
from sklearn.dummy import DummyClassifier
from sklearn.metrics import f1_score, accuracy_score, confusion_matrix, roc_auc_score, silhouette_score
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA
from xgboost import XGBClassifier

SEED = 42
from sklearn.base import BaseEstimator, ClassifierMixin
import scipy.sparse as sp
class SubsampledSVC(ClassifierMixin, BaseEstimator):
    """RBF-SVM trained on a STRATIFIED subsample (<= max_train rows). SVM training time grows ~quadratically with
    the number of rows, so on 200k+ sessions the full SVM would take hours. Rare classes are kept (>= 200 each)."""
    def __init__(self, max_train=15000, random_state=42):
        self.max_train = max_train; self.random_state = random_state
    def fit(self, X, y):
        y = np.asarray(y); rng = np.random.RandomState(self.random_state)
        if sp.issparse(X): X = X.tocsr()
        if len(y) > self.max_train:
            frac = self.max_train / len(y); keep = []
            for c in np.unique(y):
                ix = np.where(y == c)[0]; k = min(len(ix), max(200, int(len(ix) * frac)))
                keep.append(rng.choice(ix, k, replace=False))
            keep = np.concatenate(keep); X, y = X[keep], y[keep]
        self.svc_ = SVC(kernel="rbf", class_weight="balanced", probability=True, random_state=self.random_state).fit(X, y)
        self.classes_ = self.svc_.classes_; return self
    def predict(self, X): return self.svc_.predict(X)
    def predict_proba(self, X): return self.svc_.predict_proba(X)
src, out = sys.argv[1], sys.argv[2]
df = pd.read_csv(src, parse_dates=["start"]).sort_values("start").reset_index(drop=True)
if len(sys.argv) > 3:
    n_max = int(sys.argv[3])
    if len(df) > n_max: df = df.sample(n_max, random_state=SEED).sort_values("start").reset_index(drop=True); print(f"QUICK MODE: random sample of {n_max} sessions")
if df.get("simulated", pd.Series([False])).astype(bool).any():
    print("!!! SIMULATED DATA - results below only test the code, NOT real attack findings !!!")

# ---------------- labels (rule-based, from full-session behaviour) ----------------
# scan_only         : connected, never tried to log in
# brute_force       : tried passwords, never got in
# credential_check  : got in, then did NOTHING (typical bots that only validate a working login)
# tunnel_abuse      : got in and used SSH port-forwarding (direct-tcpip) as a proxy
# shell_recon       : got in and typed commands (no download / persistence / execution)
# malware_dropper   : got in and downloaded / executed files, persistence, miners
def label(r):
    if r.n_login_attempts == 0: return "scan_only"
    if not r.login_success: return "brute_force"
    if r.has_download_cmd or r.has_persistence or r.has_exec or r.has_miner or r.n_file_downloads or r.n_file_uploads:
        return "malware_dropper"
    if r.n_tunnel_requests > 0: return "tunnel_abuse"
    if r.n_commands > 0: return "shell_recon"
    return "credential_check"
df["label"] = df.apply(label, axis=1)
MIN_CLASS = 30                                    # classes with fewer sessions are merged (too small to evaluate)
rare = [c for c, n in df["label"].value_counts().items() if n < MIN_CLASS]
if rare: print("Merging rare classes into 'other_activity':", rare); df["label"] = df["label"].replace({c: "other_activity" for c in rare})
classes = [c for c in ["scan_only", "brute_force", "credential_check", "tunnel_abuse", "shell_recon", "malware_dropper", "other_activity"] if c in set(df["label"])]
y = df["label"].map({c: i for i, c in enumerate(classes)}).values
ACTIVE = {"tunnel_abuse", "shell_recon", "malware_dropper", "other_activity"}      # binary target: does real post-login activity happen?
y_bin = df["label"].isin(ACTIVE).astype(int).values
groups = df["src_ip"].values                      # keep every IP entirely in train OR test (no IP leakage)
print(df["label"].value_counts().to_string())

# ---------------- TASK A: early-detection features ----------------
num = ["n_login_attempts", "n_unique_users", "n_unique_passwords", "mean_login_gap", "min_login_gap",
       "tried_root", "hour", "ip_prior_sessions", "dst_port"]
cat = ["client_version"]
pre = lambda: ColumnTransformer([
    ("n", Pipeline([("i", SimpleImputer(strategy="median")), ("s", StandardScaler())]), num),
    ("c", Pipeline([("i", SimpleImputer(strategy="most_frequent")), ("e", OneHotEncoder(handle_unknown="ignore", min_frequency=3))]), cat)])
X = df[num + cat]
def get_models(): return {
    "Majority baseline": DummyClassifier(strategy="most_frequent"),
    "Logistic Regression": LogisticRegression(max_iter=3000, class_weight="balanced"),
    "Random Forest": RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=SEED, n_jobs=-1),
    "Extra Trees": ExtraTreesClassifier(n_estimators=300, class_weight="balanced", random_state=SEED, n_jobs=-1),
    "XGBoost": XGBClassifier(n_estimators=300, max_depth=4, learning_rate=.1, eval_metric="mlogloss", random_state=SEED, n_jobs=-1),
    "SVM (RBF)": SubsampledSVC(max_train=15000, random_state=SEED)}

models = get_models()
# (1) stratified 5-fold IP-grouped CV (random)   (2) chronological split: train first 80% of time, test last 20% (concept-drift check)
cut = int(len(df) * .8); res = []
for n, m in models.items():
    p = Pipeline([("pre", pre()), ("m", m)])
    pred = cross_val_predict(p, X, y, cv=StratifiedGroupKFold(5, shuffle=True, random_state=SEED), groups=groups)
    p.fit(X.iloc[:cut], y[:cut]); pt = p.predict(X.iloc[cut:])
    res.append(dict(Model=n, CV_accuracy=accuracy_score(y, pred), CV_macroF1=f1_score(y, pred, average="macro"),
                    Time_accuracy=accuracy_score(y[cut:], pt), Time_macroF1=f1_score(y[cut:], pt, average="macro")))
    if n == "Random Forest": cm_rf = confusion_matrix(y, pred); pred_rf = pred
res = pd.DataFrame(res); res.to_csv(f"{out}/honeypot_multiclass_results.csv", index=False)
print("\n4-class early detection\n", res.round(4).to_string(index=False))

from sklearn.metrics import classification_report
rep = pd.DataFrame(classification_report(y, pred_rf, target_names=classes, output_dict=True, zero_division=0)).T.round(3)
rep.to_csv(f"{out}/honeypot_rf_per_class.csv"); print("\nRandom Forest per-class (IP-grouped CV)\n", rep.to_string())
# binary: will this session become a successful intrusion?
rb = []
for n, m in get_models().items():          # fresh, unfitted models for the binary task
    if n == "Majority baseline": continue
    if n == "XGBoost": m = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=.1, eval_metric="logloss", random_state=SEED, n_jobs=-1)
    p = Pipeline([("pre", pre()), ("m", m)])
    pr = cross_val_predict(p, X, y_bin, cv=StratifiedGroupKFold(5, shuffle=True, random_state=SEED), groups=groups, method="predict_proba")[:, 1]
    rb.append(dict(Model=n, ROC_AUC=roc_auc_score(y_bin, pr), F1=f1_score(y_bin, pr > .5)))
rb = pd.DataFrame(rb); rb.to_csv(f"{out}/honeypot_binary_results.csv", index=False)
print("\nBinary (post-login activity vs not), 5-fold IP-grouped CV\n", rb.round(4).to_string(index=False))

plt.figure(figsize=(6, 5)); sns.heatmap(cm_rf, annot=True, fmt="d", cmap="Blues", xticklabels=classes, yticklabels=classes)
plt.xticks(rotation=30); plt.title("Random Forest - 4-class (5-fold group CV)"); plt.tight_layout(); plt.savefig(f"{out}/fig_honeypot_confusion.png"); plt.close()


# ---- TASK A2 (the meaningful one): GIVEN the bot has logged in, predict what it does NEXT ----
# scan_only / brute_force are defined by n_login_attempts, which is also a feature, so their scores are partly trivial.
# Here we keep only authenticated sessions and predict credential_check / tunnel_abuse / shell_recon / malware_dropper.
sub = (df["login_success"] == 1).values
if sub.sum() > 200 and len(set(df.loc[sub, "label"])) > 1:
    Xs, ys_txt, gs = X[sub], df.loc[sub, "label"].values, groups[sub]
    cls2 = sorted(set(ys_txt)); ys = np.array([cls2.index(v) for v in ys_txt])
    r2 = []
    for n, m in get_models().items():
        if n == "XGBoost": m = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=.1, eval_metric="mlogloss", random_state=SEED, n_jobs=-1)
        p = Pipeline([("pre", pre()), ("m", m)])
        pr_ = cross_val_predict(p, Xs, ys, cv=StratifiedGroupKFold(5, shuffle=True, random_state=SEED), groups=gs)
        r2.append(dict(Model=n, Accuracy=accuracy_score(ys, pr_), MacroF1=f1_score(ys, pr_, average="macro"),
                       **{f"F1_{c}": f1_score(ys == i, pr_ == i) for i, c in enumerate(cls2)}))
    r2 = pd.DataFrame(r2); r2.to_csv(f"{out}/honeypot_postlogin_results.csv", index=False)
    print(f"\nA2: authenticated sessions only (n={sub.sum()}), classes={cls2}\n", r2.round(3).to_string(index=False))

# ---------------- TASK B: clustering of full behaviour ----------------
cf = ["n_login_attempts", "n_unique_users", "n_unique_passwords", "n_commands", "n_unique_commands", "cmd_entropy",
      "duration", "has_recon", "has_download_cmd", "has_persistence", "has_exec", "has_miner", "n_file_downloads"]
Z = df[cf].copy()
for c in ["n_login_attempts", "n_unique_users", "n_unique_passwords", "n_commands", "n_unique_commands", "duration", "n_file_downloads"]:
    Z[c] = np.log1p(Z[c])
Z = StandardScaler().fit_transform(Z)
sil = {k: silhouette_score(Z, KMeans(k, n_init=10, random_state=SEED).fit_predict(Z), sample_size=min(20000, len(Z)), random_state=SEED) for k in range(2, 9)}
k = max(sil, key=sil.get); km = KMeans(k, n_init=10, random_state=SEED).fit(Z); df["cluster"] = km.labels_
prof = df.groupby("cluster")[cf].mean().round(2); prof["n_sessions"] = df.groupby("cluster").size()
prof.to_csv(f"{out}/honeypot_cluster_profiles.csv")
pd.Series(sil).to_csv(f"{out}/honeypot_silhouette.csv", header=["silhouette"])
P = PCA(2, random_state=SEED).fit_transform(Z)
plt.figure(figsize=(6, 5)); sc = plt.scatter(P[:, 0], P[:, 1], c=df["cluster"], cmap="tab10", s=8)
plt.title(f"K-Means attacker profiles (k={k}, silhouette={sil[k]:.2f})"); plt.xlabel("PC1"); plt.ylabel("PC2")
plt.tight_layout(); plt.savefig(f"{out}/fig_honeypot_clusters.png"); plt.close()
print(f"\nBest k={k} (silhouette {sil[k]:.3f})\n", prof.to_string())

# ---------------- descriptive stats for the thesis ----------------
top = {"top_source_ips": df.src_ip.value_counts().head(10).to_dict(), "sessions": int(len(df)),
       "unique_ips": int(df.src_ip.nunique()), "label_counts": df.label.value_counts().to_dict()}
json.dump(top, open(f"{out}/honeypot_descriptive.json", "w"), indent=1, default=int)
df.to_csv(f"{out}/sessions_labeled.csv", index=False)
