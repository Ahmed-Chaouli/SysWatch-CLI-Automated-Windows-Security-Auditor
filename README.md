# SysWatch-CLI: Automated Windows Security Auditor 🛡️

**SysWatch-CLI** is a professional PowerShell-based tool designed to bridge the gap between complex system logs and actionable security insights. Born from a real-world need to monitor workstation integrity, it automates the reconstruction of user sessions and identifies behavioral anomalies.

---

## 🌟 Key Features
- **Session Reconstruction:** Automatically correlates Login/Logout events (Event IDs 4624/4634) into a readable timeline.
- **Anomaly Detection:** Built-in logic to flag off-hours access and suspicious remote connections (RDP).
- **Professional Exporting:** Supports `JSON` and `CSV` formats for seamless integration with SIEM tools (Splunk, ELK) or Excel.
- **System Filtering:** Intelligently filters out noisy system accounts (DWM, LocalService) to focus on human activity.

---

## 🛠️ Technical Architecture
The tool is built using a modular functional approach:
1. **In those Modules:** Log Collection -> Data Parsing -> Statistical Analysis -> Multi-format Reporting.
2. **Security First:** Requires Administrator privileges to access the Protected Security Event Log.

---

## 🚀 Quick Start

### Prerequisites
- Windows 10/11 or Windows Server.
- PowerShell 5.1+ (Run as Administrator).

### Usage Examples
**Basic Audit (Last 24 Hours):**
```powershell
.\SysWatch-CLI.ps1