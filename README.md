# Automated SOC Detection, Monitoring, and AI Incident Reporting Lab

A multi-node virtualized Security Operations Center (SOC) lab demonstrating automated web attack detection, telemetry collection, alerting, and real-time AI-generated incident reporting.

---

## Architecture Overview

The lab consists of three isolated Kali Linux nodes communicating over a local network:

| Node | Role | IP Address | Primary Components |
| :--- | :--- | :--- | :--- |
| **Machine 1** | Attacker | `192.168.100.40` | `sqlmap`, `hydra`, `hping3`, `apachebench` |
| **Machine 2** | Target Server | `192.168.100.41` | DVWA, Apache2, MySQL, Promtail, Exporters |
| **Machine 3** | Monitoring & AI | `192.168.100.39` | Prometheus, Loki, Grafana, Flask Webhook, Groq AI |

```text
[ Machine 1: Attacker ]
       │ (SQLi / Brute Force / DDoS)
       ▼
[ Machine 2: Target Server ]
       │ (Logs & Metrics)
       ▼ Promtail / Node / Apache / MySQL Exporters
[ Machine 3: Monitoring Node ] ──► Prometheus & Loki ──► Grafana Rules
                                                            │ (Webhook)
                                                            ▼
                                                   Flask AI Engine (Groq)
                                                            │
                                                            ▼
                                                     #security-alerts (Slack)
