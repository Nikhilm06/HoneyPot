# 🛡️ Multi-Service Honeypot System

A robust, multi-threaded honeypot designed to simulate SSH, HTTP, and custom login services while capturing detailed attacker telemetry and providing real-time threat analysis.

## 📋 Table of Contents
- [Prerequisites](#-prerequisites)
- [Installation](#-installation)
- [How to Run](#-how-to-run)
- [System Architecture](#-system-architecture)
- [Security Features](#-security-features)

---

## 🛠️ Prerequisites
- **Python 3.8 or higher**
- Administrative/Sudo privileges (to listen on restricted ports like 22 or 80)

## 📦 Required Libraries
The project uses the following external libraries:
1. **Flask**: Powers the web dashboard and REST API.
2. **Requests**: Handles GeoIP lookups and Telegram notifications.

Install them all at once using:
```bash
pip install -r requirements.txt
```

---

## 🚀 How to Run

### **Option 1: Quick Start (Windows)**
Simply double-click the `run_honeypot.bat` file in the project folder. This will automatically:
1. Start the Honeypot Server.
2. Start the Monitoring Dashboard.

### **Option 2: Manual Start (Command Line)**
1. **Start the Server**:
   ```bash
   python server.py
   ```
2. **Start the Dashboard** (in a new terminal window):
   ```bash
   python dashboard.py
   ```

**Access the UI**: Open your browser and go to [http://127.0.0.1:5000](http://127.0.0.1:5000)

---

## 🏗️ System Architecture
- **server.py**: Core multi-threaded TCP listener.
- **dashboard.py**: Flask-based analytics engine and REST API.
- **detector.py**: Real-time threat scoring and attack pattern recognition.
- **database.py**: Thread-safe SQLite persistence layer.
- **notifier.py**: Real-time Telegram alert integration.
- **logger.py**: Structured JSON logging and GeoIP processing.

## 🛡️ Security Features
- **Dynamic Threat Scoring**: Ranks IPs based on behavior.
- **Realism Simulation**: Adds random latency and deceptive success messages.
- **Rate Limiting**: Protects against DoS by capping connections per IP.
- **Telegram Alerts**: Instant notification for high-severity threats.
- **SQLite Persistence**: Long-term storage of all security events.
