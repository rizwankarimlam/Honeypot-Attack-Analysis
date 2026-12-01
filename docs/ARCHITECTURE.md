# Architecture

```mermaid
flowchart LR
    A[Attacker simulator<br/>attack_sim.py] -->|SSH| B[Cowrie honeypot<br/>isolated Docker network]
    B -->|cowrie.json| C[Logstash]
    C --> D[(Elasticsearch)]
    D --> E[Kibana dashboard]
    D --> F[Live demo page<br/>lab/live_demo.py]
    B -->|exported log| G[cowrie_parser.py<br/>sessions + rule-based labels]
    H[(CyberLab public dataset<br/>222,767 sessions)] --> G
    G --> I[honeypot_ml.py<br/>5 models + K-Means]
    I --> J[results, figures]
```

**Isolation.** Cowrie runs on a Docker network with `internal: true`: no internet access and not published to the host or LAN. Elasticsearch and Kibana are bound to `127.0.0.1`.

**Two data sources, never mixed.**
1. *Own lab:* a controlled simulator (client banner `SSH-2.0-ThesisLabSim_1.0`) produces scripted attacker behaviour. It demonstrates the pipeline end to end and is **not** evidence about real attackers.
2. *Public CyberLab dataset* (Zenodo 3687527): real attacker traffic captured by Cowrie sensors, used for all reported ML results.

**Labels (rule-based, from what Cowrie logged):** `scan_only`, `brute_force`, `credential_check`, `shell_recon`, `malware_dropper`, `tunnel_abuse`.

**Early-detection design.** The supervised task predicts the final label using only information available *before any command is typed* (login attempts, unique users/passwords, timing between attempts, root tried, hour, IP history, destination port, client version). Post-login fields define the labels, so using them would be circular. Cross-validation is grouped by source IP, and a chronological split is reported as a second check.
