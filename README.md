<div align="center">

# DarkBrute

**An advanced enterprise credential security platform for identifying weak authentication — built in Python.**

Engineered by [**Team Dark Neural Network (DNN)**](https://darkneuralnetwork.com)

![Python](https://img.shields.io/badge/Python-3.9+-blue?style=flat-square&logo=python)
![Local First](https://img.shields.io/badge/Local--First-green?style=flat-square)
![CI/CD](https://img.shields.io/badge/CI%2FCD-Automated_Releases-2088FF?style=flat-square&logo=github-actions)
![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=flat-square)

[**Install**](#installation) · [**Quick Start**](#-quick-start-guide) · [**Detailed Overview**](#-detailed-overview)

</div>

DarkBrute is an advanced enterprise credential security platform designed for identifying weak authentication, default credentials, and poor password hygiene across authorized IoT and network infrastructure. It operates as both a defensive configuration scanner (static inspection) and an active, proxy-routed bruteforcer (live credential testing).

---

## ⚠️ STRICT DISCLAIMER: AUTHORIZED USE ONLY

**DarkBrute is designed strictly for defensive security assessments and authorized penetration testing.** 

The credential-validation modules and active bruteforcer perform live login attempts that can cause account lockouts, trigger intrusion detection systems, and disrupt network services. 

By using this software, you explicitly agree to the following terms:
1. **Explicit Authorization:** You must only use DarkBrute against infrastructure, networks, and systems that you own or have **explicit, written consent** to assess. 
2. **Legal Compliance:** You are solely responsible for ensuring your actions comply with all applicable local, state, and federal laws and regulations regarding computer security and unauthorized access.
3. **Discretion and Care:** The active bruteforcing capabilities must be used with extreme caution. Features like proxy rotation and rate-limit evasion are provided to test the resilience of defensive monitoring systems, not to bypass them maliciously. Always coordinate with network administrators and security operations centers (SOC) before initiating active tests.
4. **No Liability:** The authors and maintainers of DarkBrute assume absolutely no liability for any misuse of this tool, accidental damage, service disruption, or legal repercussions resulting from its application. 

**IF YOU DO NOT HAVE EXPLICIT PERMISSION TO TEST A TARGET, DO NOT USE THIS TOOL.**

---

## 📖 Detailed Overview

DarkBrute is built with a philosophy of "defensive-first" assessment, supplemented by active testing capabilities to provide a complete picture of an organization's credential security posture.

### 1. Configuration Inspection (Primary Mode)
The recommended and safest way to use DarkBrute. It connects to device management interfaces (or reads offline configuration exports) to statically analyze the system state. 
- **Zero Login Attempts:** It does not actively guess passwords.
- **Exhaustive Detection:** Finds weak hashes, default accounts, empty passwords, and insecure management services directly from the configuration.
- **Safe for Production:** Completely safe to run against production environments without risk of account lockout.

### 2. Active Bruteforcer (Validation Mode)
When active validation is authorized, DarkBrute can execute targeted login attempts against discovered services.
- **Proxy Engine:** Supports proxy rotation and source-IP distribution (using real proxy IPs with automatic failover) to distribute the load and test brute-force detection mechanisms.
- **Smart Evasion & Backoff:** Uses jitter-based sleep randomization and intelligent backoff on rapid-failure clusters to avoid overwhelming target services.
- **Lockout Awareness:** Tracks per-host failures to respect account-lockout thresholds and durations, preventing accidental denial-of-service.

### Key Capabilities
- **Massive Dictionary Support:** Tests over 9,900+ curated credentials against all in-scope assets.
- **Network Discovery:** Automatically discovers assets via ARP, SNMP, and ONVIF.
- **Vendor Agnostic Core:** Supports major vendors via plugins (MikroTik, Huawei, Hikvision, Dahua, Cisco, Fortinet, etc.) without altering the core engine.
- **Scheduled Scanning:** Run recurring audits based on a cron-like schedule, strictly adhering to defined maintenance windows.
- **Enterprise Integrations:** Supports secret vaults (env, file, vault references) to keep credentials out of plaintext configs, and exports audit logs in SIEM-compatible formats like CEF and JSON-lines.
- **GUI Proxy Manager:** Includes a built-in web interface for managing free proxy sources, live proxy pools, and request routing.

---

## 🚀 Quick Start Guide

### Installation
```bash
# Set up virtual environment
python3 -m venv .venv 
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Configuration Setup
All operations require a defined scope and asset inventory.
```bash
# Copy example configurations
cp config/scope.example.yaml config/scope.yaml
cp config/config.example.yaml config/config.yaml
cp config/assets.example.yaml config/assets.yaml
cp config/curated-credentials.example.txt config/curated-credentials.txt
```
*Note: Edit `config/scope.yaml` and `config/assets.yaml` to include only the infrastructure you are authorized to test.*

### 1. Static Configuration Inspection (Safe Mode)
Run a static audit against your defined assets. This does not perform live logins.
```bash
darkbrute --scope config/scope.yaml --role auditor audit-config --inventory config/assets.yaml
```

To fetch live configurations from assets (using your authorized management credentials):
```bash
cp config/management-credentials.example.yaml config/mgmt-creds.yaml
chmod 600 config/mgmt-creds.yaml

darkbrute --scope config/scope.yaml audit-config \
    --inventory config/assets.yaml \
    --management-creds config/mgmt-creds.yaml
```

### 2. Active Credential Validation (Authorized Use Only)
Perform a bounded, authorized credential check using a specific list.
```bash
darkbrute --scope config/scope.yaml --role approver validate-credentials \
    --enable-credential-validation --i-am-authorized \
    --credential-list config/curated-credentials.txt \
    --max-attempts-per-host 3 --min-interval-seconds 5 --dry-run
```

### 3. Full Bruteforcing with Proxy Rotation
For comprehensive, authorized penetration testing, enable the full bruteforce engine with proxy support.
```bash
# Start the Proxy Manager GUI to monitor proxy health
darkbrute gui # Available at http://127.0.0.1:8081

# Launch the bruteforcer
darkbrute --scope config/scope.yaml brute \
    --mode full --enable-proxy --proxy-sources 5 \
    --per-host-max 50 --per-host-interval 1.0 \
    --global-rate 10.0 --concurrency 8
```

### 4. Advanced Features
**Reporting & SIEM Export:**
```bash
# Export audit logs in CEF format for SIEM integration
darkbrute --scope config/scope.yaml --role viewer export-audit --format cef

# Generate an executive HTML report from a JSON result file
darkbrute --scope config/scope.yaml report --result-file reports/darkbrute-report-*.json --formats executive
```

**Scheduled Scans:**
```bash
cp config/schedule.example.yaml config/schedule.yaml
darkbrute --scope config/scope.yaml --role auditor run-scheduled --schedule config/schedule.yaml --list 8
```

---

## 📚 Further Documentation

For in-depth guides on specific components, refer to the `docs/` directory:
- [API Reference](docs/API.md)
- [Authorization & RBAC](docs/AUTHORIZATION.md)
- [Proxy & Routing Engine](docs/PROXY.md)
- [Secrets & Vault Integration](docs/SECRETS.md)
- [Scheduled Scanning](docs/SCHEDULED.md)
- [Container Deployment](docs/CONTAINER.md)
- [Vulnerability Feed](docs/VULN_FEED.md)

## ⚖️ License
Provided for authorized defensive security assessment. See `LICENSE` for terms.

---

<div align="center">

### Engineered by [Dark Neural Network](https://darkneuralnetwork.com)
*Building the next generation of intelligent autonomous systems.*

🌐 [Website](https://darkneuralnetwork.com) · ⭐ Star on GitHub · 🤝 Join the Community

**DarkBrute is not just an assessment tool. It is a foundation for building intelligent security systems.**

</div>
