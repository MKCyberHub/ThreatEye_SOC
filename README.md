# 🛡️ ThreatEye SOC
### Python-Based Security Monitoring & Analysis Prototype

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)


---

## 🔍 Project Overview

ThreatEye SOC is a Python-based security analysis prototype designed to assess local system configurations, analyze authentication logs, and present security findings through an interactive graphical dashboard.

The application supports rule-based alert classification, evidence review, remediation recommendations, and structured JSON report generation.

Developed as a practical cybersecurity project, ThreatEye SOC demonstrates fundamental concepts of Security Operations Center (SOC) workflows, endpoint security assessment, and security event analysis.

---

## 🚀 Key Features

### 🛡️ System Security Assessment
- Performs local security posture checks.
- Reviews system security configurations.
- Identifies potential configuration weaknesses.

### 🔥 Firewall Analysis
- Checks firewall status.
- Reports unavailable or unverified firewall configurations.
- Provides recommendations for further investigation.

### 🌐 TCP Service Monitoring
- Identifies listening TCP endpoints.
- Provides visibility into local network services.
- Highlights potentially exposed remote-access services for review.

### 🚨 Security Log Analysis
- Analyzes imported CSV authentication logs.
- Identifies repeated failed login events.
- Detects account lockout indicators.

### 📊 Security Dashboard
- Interactive graphical interface.
- Severity-based findings.
- Visual alert distribution.
- Detailed evidence and remediation guidance.

### 🔐 Report Generation
- Exports security findings in JSON format.
- Includes system information and investigation results.
- Supports structured documentation of security observations.

---

## ⚙️ Technologies & Installation

### 💻 Technologies Used

- **Programming Language:** Python 3
- **GUI Framework:** Tkinter
- **Operating Systems:** Linux / Windows
- **Data Processing:** CSV and JSON
- **System Interaction:** Python Subprocess
- **Security Concepts:** SOC Monitoring, Log Analysis, Endpoint Security

### 📥 Installation

**1. Clone the repository**

```bash
git clone https://github.com/YOUR-USERNAME/ThreatEye-SOC.git
```

**2. Navigate to the project directory**

```bash
cd ThreatEye-SOC
```

**3. Install Tkinter on Kali Linux if required**

```bash
sudo apt update
sudo apt install python3-tk
```

**4. Run ThreatEye SOC**

```bash
python3 ThreatEye_SOC.py
```

The graphical security dashboard will launch in a separate window.

---

## 🔬 How It Works

ThreatEye SOC follows a structured security analysis workflow.

**Step 1: Launch the Application**

Start the Python application to access the graphical dashboard.

**Step 2: Perform Security Assessment**

Select `Scan Local Posture` to inspect supported local security configurations.

**Step 3: Analyze Security Logs**

Import a CSV file containing security events for rule-based analysis.

**Step 4: Review Security Findings**

Examine findings classified by severity:

- 🔴 High
- 🟠 Medium
- 🟢 Low
- 🔵 Informational

**Step 5: Investigate Alerts**

Review supporting evidence and recommended remediation actions.

**Step 6: Generate Reports**

Export findings into a structured JSON report for documentation and further analysis.

---

### 🔐 Security & Ethical Usage

ThreatEye SOC is an educational security monitoring prototype intended for authorized systems and controlled environments.

The application performs lightweight security posture checks and rule-based log analysis.

It is not a comprehensive vulnerability scanner, enterprise SIEM, or continuous real-time threat detection platform.

Security findings should be independently verified before drawing conclusions about system vulnerabilities or security incidents.

---

### 💻 Developed By

**Munizah Khan | MkCyberHub**
