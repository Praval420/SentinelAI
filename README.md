# SentinelAI: Stealth Malware Analysis Sandbox

SentinelAI is a high-fidelity, isolated malware analysis platform designed for behavioral and static evaluation of Windows and Linux threats. It executes samples in a hardened Docker container, capturing system-level calls (syscalls) to determine the true intent of the malware (Ransomware, Spyware, Droppers, etc.) without exposing the host system.

---

## 🚀 Key Features

*   **Behavioral Monitoring:** Uses `strace` to track file modifications, process creation, and network requests inside the container.
*   **Amd64 Emulation:** Purpose-built for Macs with Apple Silicon (M1/M2/M3) using Rosetta 2 to emulate x86 Windows malware correctly.
*   **Hybrid Analysis:** Combines static PE header inspection with dynamic behavior for high-confidence classification.
*   **AI-Powered Reports:** Integrated with **Google Gemini API** to generate intelligent post-execution summaries and threat assessments.
*   **Persistent Reporting:** Every scan creates a unique, timestamped HTML and JSON report in the `reports/` directory.

---

## 🛠️ Installation & Setup

### 1. Prerequisite
*   **Docker Desktop installed and running.**
*   **Python 3.9+** installed on the host.

### 2. Clone the Repository
```bash
git clone https://github.com/Tanish-og/SentinelAI.git
cd SentinelAI
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configuration
1.  Copy the environment template:
    ```bash
    cp .env.example .env
    ```
2.  Open `.env` and add your **Google Gemini API Key**.
3.  Ensure `SENTINELAI_ENABLE_LLM="true"` is set to see the AI analysis.

---

## 🧪 Running the Analysis

### 1. Build the Sandbox
Before the first run, ensure the Docker image is built for your architecture (the build command handles emulation on Apple Silicon):
```bash
docker build -t sentinelai-sandbox -f Dockerfile.sandbox .
```

### 2. Run a Sample Scan
Use `demo.py` to analyze a file. The sandbox will run the sample for 60 seconds (stealth mode) and then generate a report.

**Windows Malware (.exe):**
```bash
python3 demo.py data/samples/agentesla.exe
```

**Python Simulation:**
```bash
python3 demo.py data/samples/ransomware_sim.py
```

---

## 📄 View Reports
After the analysis completes, the script will output a file path:
`📄 VIEW HTML REPORT: file:///Users/.../reports/sandbox_report_timestamp.html`

Open this file in any browser to see the full behavioral timeline, file I/O charts, and AI threat assessment.

---

## 🚫 Disclaimer
This tool is for **research and educational purposes only**. Always handle malware with extreme caution. The sandbox provides isolation, but no sandbox is 100% impenetrable.
