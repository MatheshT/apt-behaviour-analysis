# Advanced Persistent Threat (APT) Behaviour Analysis

**Domain:** Cyber Threat Intelligence (CTI) — Problem Statement #1  
**Course:** B.E. - CSE (Cyber Security)  
**Institution:** Sri Shakthi Institute of Engineering & Technology  

## Team No: 8
- Jeeviraj V
- Mathesh T
- Jeevith V
- Abhiraj Kumar

**Guide:** Ms. Meha Priyadharshini, Assistant Professor, Department of Cyber Security

---

## About the Project
A real-data Cyber Threat Intelligence (CTI) project to detect hidden, long-time APT attacks by linking indicators of compromise (IOCs) and attacker techniques instead of checking isolated alerts.

### Planned Real Data Sources (No Fake / Demo Data)
- **MITRE ATT&CK Enterprise STIX 2.1** (APT groups, techniques, software)
- **Live Open-Source Threat Feeds:** Abuse.ch Feodo Tracker, Abuse.ch SSLBL, Emerging Threats Compromised IPs, OpenPhish, Spamhaus DROP, CISA KEV
- **Real Captured Telemetry:** OTRF Security-Datasets (APT29 Day 1 Windows Sysmon / Security / PowerShell & Zeek logs)
- **Read-Only Local Monitoring:** Live active network connections, processes, and Windows Event Logs

### Planned Features
- IOC & CIDR matching against live open-source feeds
- Multi-stage APT kill-chain correlation across hosts and time
- MITRE ATT&CK technique mapping & APT group similarity ranking
- Unsupervised anomaly detection using `IsolationForest`
- Interactive SOC dashboard (Streamlit + ECharts) with STIX 2.1 JSON export

---

## Current Status
- [x] Topic finalized & **Review Presentation** ready: [`Team8_APT_Behaviour_Analysis_Zeroth_Review.pptx`](./Team8_APT_Behaviour_Analysis_Zeroth_Review.pptx)
- [x] **IEEE Two-Column Reference Paper Compendium** (47 pages, even-page starts): [`Team8_APT_Behaviour_Analysis_IEEE_TwoCol_50p.pdf`](./Team8_APT_Behaviour_Analysis_IEEE_TwoCol_50p.pdf)
- [x] Live CTI feed ingestion & SQLite database (`src/feeds.py`, `src/db.py`)
- [x] Detection, correlation, ML anomaly & MITRE attribution engine (`src/engine.py`, `src/telemetry.py`)
- [x] Streamlit interactive dashboard & tests (`app.py`, `tests/test_engine.py`)

## Quick Start
```bash
pip install -r requirements.txt
streamlit run app.py
```

## References
1. S. Della Penna, R. Natella, V. Orbinato, L. Parracino, and L. Pianese, "CTI-HAL: A Human-Annotated Dataset for Cyber Threat Intelligence Analysis," in *Proc. IEEE EuroS&PW*, 2025, doi: 10.1109/EuroSPW67616.2025.00014.
2. IBM Security, *Cost of a Data Breach Report 2025*. Armonk, NY, USA: IBM Corporation, 2025.
3. Google Cloud / Mandiant, *M-Trends 2025 Report*. Reston, VA, USA: Mandiant, 2025.
4. MarketsandMarkets, *Threat Intelligence Market — Global Forecast to 2030*, Market Research Report, 2025.
5. B. Al-Sada, A. Sadighian, and G. Oligeri, "Analysis and Characterization of Cyber Threats Leveraging the MITRE ATT&CK Database," *IEEE Access*, vol. 12, pp. 1217–1234, 2024, doi: 10.1109/ACCESS.2023.3344680.
6. Y. Kim, I. Lee, H. Kwon, K. Lee, and J. Yoon, "BAN: Predicting APT Attack Based on Bayesian Network With MITRE ATT&CK Framework," *IEEE Access*, vol. 11, pp. 91949–91968, 2023, doi: 10.1109/ACCESS.2023.3306593.
7. S. J. Roberts and R. Brown, *Intelligence-Driven Incident Response: Outwitting the Adversary*, 2nd ed. Sebastopol, CA, USA: O'Reilly Media, 2023.
8. B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, *MITRE ATT&CK: Design and Philosophy*, The MITRE Corporation, McLean, VA, USA, Tech. Rep., Mar. 2020.
9. C. S. Johnson, M. L. Badger, D. A. Waltermire, J. Snyder, and C. Skorupka, *Guide to Cyber Threat Information Sharing*, NIST Special Publication 800-150. Gaithersburg, MD, USA: National Institute of Standards and Technology, Oct. 2016.
10. Open Threat Research Forge (OTRF), *Security-Datasets: APT29 Evaluation Datasets*, GitHub Repository. Available: https://github.com/OTRF/Security-Datasets
