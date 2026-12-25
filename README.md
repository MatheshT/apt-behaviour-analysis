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
- [ ] Live CTI feed ingestion & SQLite database
- [ ] Detection, correlation, ML anomaly & MITRE attribution engine
- [ ] Streamlit interactive dashboard & tests

## References
1. S. J. Roberts and R. Brown, *Intelligence-Driven Incident Response: Outwitting the Adversary*, 2nd ed. O'Reilly Media, 2023.
2. C. S. Johnson et al., *Guide to Cyber Threat Information Sharing*, NIST SP 800-150, Oct. 2016.
3. B. E. Strom et al., *MITRE ATT&CK: Design and Philosophy*, The MITRE Corporation, Mar. 2020.
4. IBM Security, *Cost of a Data Breach Report 2025*, 2025.
5. Google Cloud / Mandiant, *M-Trends 2025 Report*, 2025.
6. Open Threat Research Forge (OTRF), *Security-Datasets: APT29 Evaluation Datasets*, https://github.com/OTRF/Security-Datasets
7. MarketsandMarkets, *Threat Intelligence Market — Global Forecast to 2030*, 2025.
