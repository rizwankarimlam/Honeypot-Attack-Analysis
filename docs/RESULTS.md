# Results (CyberLab Cowrie data, 2019-06-01 to 2019-06-14)

Source: Sedlar, Kren, Štefanič Južnič, Volk (2020), Zenodo record 3687527, CC BY 4.0. 222,767 sessions, 2,326 (pseudonymised) source IPs. Parser re-run with a fixed regex changed 0 labels; a second full run reproduced the first to 4 decimals (seed 42).

## Task 1: early detection, 6 classes (pre-command features only)
5-fold IP-grouped cross-validation, and a chronological 80:20 split as a second check.

| Model | CV accuracy | CV macro-F1 | Chrono accuracy | Chrono macro-F1 |
|---|---|---|---|---|
| Majority baseline | 0.826 | 0.151 | 0.801 | 0.148 |
| Logistic Regression | 0.360 | 0.689 | 0.199 | 0.553 |
| Random Forest | 0.639 | 0.791 | 0.637 | 0.664 |
| **Extra Trees** | 0.773 | **0.798** | 0.763 | 0.668 |
| XGBoost | 0.863 | 0.785 | 0.835 | 0.648 |
| SVM (RBF, ≤15,000-row subsample) | 0.352 | 0.691 | 0.198 | 0.531 |

Macro-F1 is the primary metric because 83% of sessions are `credential_check` (the majority baseline reaches 0.826 accuracy but only 0.151 macro-F1).

Random Forest per-class F1: scan_only 1.00, brute_force 0.99, credential_check 0.75, tunnel_abuse 0.244, shell_recon 0.827, malware_dropper 0.933.

## Task A2: authenticated sessions only (n = 215,420, 4 classes)
Macro-F1: Extra Trees 0.699, Random Forest 0.691, XGBoost 0.686, Logistic Regression 0.581, SVM 0.571 (majority baseline 0.230).

## Binary: will an authenticated session do anything after login?
ROC-AUC only 0.57 to 0.65 (LR 0.653, XGB 0.642, SVM 0.629, RF 0.614, ET 0.569). This is a weak, honestly reported negative result: behaviour after login is not visible in pre-login features.

## Clustering (K-Means, unsupervised)
The global best k = 2 is a trivial split (220,687 idle sessions vs 2,080 active ones). Clustering only the active sessions (2,203) gives k = 4 with silhouette 0.64.

## Limitations
* `scan_only` and `brute_force` scores near 1.0 are almost definitional (the label follows the login-attempt features).
* `tunnel_abuse` is hard to separate from `credential_check` using pre-login features (F1 0.244).
* Macro-F1 drops by about 0.13 under the chronological split (temporal drift).
* Labels are rule-based, not human-annotated; "login success" reflects the honeypot configuration, not a real compromise.
* The data is from 2019 (EU/US sensors); the own-lab traffic is simulated.

## Figures
![Model comparison](figures/fig4_3_model_macroF1.png)
![Label distribution](figures/fig4_4_label_distribution.png)
![Active-session clusters](figures/fig4_2_clusters_active.png)
