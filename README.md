# Intelligent Honeypot-Based Network Attack Detection and Analysis System

Final-year project (CSE, Daffodil International University, 2026) by **Md Rizwan Karim Lam**.

An end-to-end, reproducible pipeline that captures SSH attacks with a **Cowrie** honeypot, stores and visualises them with the **ELK stack** in an isolated Docker lab, turns raw logs into labelled sessions, and evaluates machine-learning models for **early attack-type detection** on a large public Cowrie dataset (222,767 real sessions). Two live demos are included: an SSH-lab dashboard and a three-part localhost web-attack demo.

**Live demo (runs in your browser, nothing is sent anywhere):** https://rizwankarimlam.github.io/Honeypot-Attack-Analysis/ (served from `docs/index.html` with GitHub Pages)

> **Honest scope.** All reported ML results come from the public CyberLab dataset. Traffic from the own lab is *simulated* (a script) and only demonstrates that the pipeline works. Session labels are rule-based.

## Highlights
* **Lab:** Cowrie + Logstash + Elasticsearch + Kibana in Docker, Cowrie on an internal network with no internet access.
* **Parser:** Cowrie JSON → one row per session, with rule-based labels: `scan_only`, `brute_force`, `credential_check`, `shell_recon`, `malware_dropper`, `tunnel_abuse`.
* **Leakage-aware ML:** only information available *before any command is typed*; IP-grouped cross-validation plus a chronological split; macro-F1 against a majority baseline.
* **Best result:** Extra Trees, macro-F1 **0.798** (majority baseline 0.151); drops to 0.668 on a chronological split (temporal drift).
* **Negative results reported:** predicting post-login activity from pre-login features reaches only ROC-AUC 0.57 to 0.65.
* **Early warning:** the dashboard raises per-IP warnings (brute force, successful login with a guessed password, activity inside the admin panel, exploitation attempts, scans).
* **Standards mapping:** every alert is mapped (indicatively) to OWASP Top 10 (2021) and MITRE ATT&CK, and a CSV/JSON report can be downloaded from the dashboard.
* **Honeytoken traps:** fake secret files (listed only in `robots.txt` and an HTML comment) raise an instant Critical alert when touched; reuse of the fake credential found in them is flagged too.
* **Attacker profiles:** a per-IP risk score (0-100, transparent heuristic, not a trained model), a plain-language incident report, MITRE/OWASP tags and recommended actions.
* **Telegram alerts (local version):** Critical and High warnings are sent to your own Telegram bot (de-duplicated, with a cooldown). Without a token, alerts are saved to `alerts_outbox.log`.
* **Auto-block (simulated, opt-in):** an IP whose risk score reaches 70 is put on a block list and the demo site answers it with HTTP 403. No real firewall is touched.
* **Detector stress test:** an evasion test shows what the rule-based web detector misses ([`docs/EVASION_TEST.md`](docs/EVASION_TEST.md)).

Full tables and limitations: [`docs/RESULTS.md`](docs/RESULTS.md). Design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Repository layout
```
src/        cowrie_parser.py, parse_all.py, download_cyberlab.py, honeypot_ml.py, compare_labels.py
lab/        Docker lab (Cowrie + ELK + attacker simulator), live demo page, start/stop scripts (Windows)
ml/         train_demo_model.py (exports the demo model to JSON), model_full.json
web_demo/   decoy website + attacker console + dashboard + evasion_test.py (stdlib only, localhost)
docs/       architecture, results, evasion test, figures, index.html (browser live demo for GitHub Pages)
```

## Quick start

### 1. Reproduce the ML results (needs Python 3.10+, ~95 MB download)
```bash
pip install -r requirements.txt
python src/download_cyberlab.py          # downloads and verifies 14 days of the public dataset (MD5 checked)
python src/parse_all.py cyberlab_data sessions.csv
mkdir results
python src/honeypot_ml.py sessions.csv results      # add a third argument (e.g. 20000) for a quick test run
```
Fixed seed (42); a repeat run reproduces the numbers.

### 2. Web-attack demo (no Docker, Python only)
```bash
cd web_demo
python demo_site.py            # decoy website      http://localhost:8081
python attacker_console.py     # attacker console   http://localhost:8082
python web_dashboard.py        # honeypot dashboard http://localhost:8083
```
On Windows you can double-click `start_demo.py` (starts all three and opens the browser; close its window to stop) or use `start_web_demo.bat`. To stress-test the detection rules: `python evasion_test.py`. See [`web_demo/README.md`](web_demo/README.md).

### 3. SSH honeypot lab (Docker Desktop, 8 GB+ RAM)
```bash
cd lab
docker compose up -d cowrie elasticsearch kibana logstash    # use -f docker-compose.laptop.yml on 8 GB machines
docker compose run --rm attacker                             # controlled lab traffic (300 sessions)
python live_demo.py                                          # http://localhost:8000
```
Kibana runs at http://localhost:5601. Details in [`lab/README.md`](lab/README.md).

## Data
The CyberLab Cowrie dataset is **not** included. It is downloaded from Zenodo (record 3687527, CC BY 4.0):

> Sedlar, U., Kren, A., Štefanič Južnič, L., Volk, M. (2020). *Cowrie honeypot dataset (CyberLab).* Zenodo. https://doi.org/10.5281/zenodo.3687527

Please cite the original authors if you reuse the data.

## Responsible use
* The honeypot lab is isolated (`internal: true` Docker network; Elasticsearch and Kibana bound to `127.0.0.1`). Do not expose it to the internet without a proper security review.
* The attacker simulator and the web attacker console talk only to targets you own on this machine, and the web console **refuses every target except `127.0.0.1` / `localhost`**. Do not use them against systems you do not own.
* No real credentials are used anywhere. The demo login `admin` / `admin123` is a planted decoy.

## Known limitations
* Own-lab traffic is simulated; real-attacker claims rest on the 2019 CyberLab data (EU/US sensors).
* Labels are rule-based, so scores for `scan_only` and `brute_force` are close to definitional.
* `tunnel_abuse` is hard to separate from `credential_check` from pre-login features alone (F1 0.244).
* The Random Forest on the live demo page sees post-login behaviour, so it re-learns the labelling rules (circular); it is a demo, not a result.
* The web demo detects attacks with regular expressions, not machine learning. The evasion test shows they miss double-encoded, comment-split and alternative-syntax payloads and flag some benign text containing attack-like words.

## Future work
Real internet deployment on a cloud VM with hardening, additional honeypot types (for example Dionaea), human-validated labels, drift-aware retraining, and mapping labels to MITRE ATT&CK techniques.

## License
Code: MIT (see [`LICENSE`](LICENSE)). Dataset: CC BY 4.0, by its original authors.
