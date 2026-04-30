# SentinelAI — Integration Setup Guide

## What You Received

| File | Size | Purpose |
|---|---|---|
| `SentinelAI_source.zip` | ~80 KB | Full source code |
| `sentinelai-app.tar.gz` | ~129 MB | Host app Docker image |
| `sentinelai-sandbox.tar.gz` | ~1.2 GB | Malware sandbox Docker image |

---

## Prerequisites

- **Docker Desktop** installed and running → https://www.docker.com/products/docker-desktop/
- **Python 3.9+** (only needed if running outside Docker)

---

## Step 1 — Load Docker Images

```bash
# Load the host app image
docker load < sentinelai-app.tar.gz

# Load the sandbox image (required for malware execution)
docker load < sentinelai-sandbox.tar.gz

# Verify both images are loaded
docker images | grep sentinelai
# Expected output:
# sentinelai-app       latest    ...   ~127MB
# sentinelai-sandbox   latest    ...   ~4.86GB
```

---

## Step 2 — Extract Source Code

```bash
unzip SentinelAI_source.zip -d .
cd SentinelAI_clean
```

---

## Step 3 — Configure Environment

```bash
# Copy the example env file
cp .env.example .env

# Edit .env and add your Gemini API key (optional — for AI analysis)
# GEMINI_API_KEY="your-key-here"
# SENTINELAI_ENABLE_LLM="true"
```

---

## Step 4 — Run a Scan

### Option A: Run directly with Python (recommended for development)

```bash
# Install dependencies
pip install -r requirements.txt

# Run a demo scan on a sample file
python3 demo.py data/samples/benign_script.py
python3 demo.py data/samples/downloader_sim.py
python3 demo.py data/samples/ransomware_sim.py

# View the HTML report that gets generated in reports/
```

### Option B: Run fully inside Docker

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v $(pwd)/reports:/app/reports \
  -v $(pwd)/data/logs:/app/data/logs \
  -e GEMINI_API_KEY=your_key_here \
  sentinelai-app:latest \
  python3 demo.py data/samples/benign_script.py
```

> ⚠️ **Important:** `-v /var/run/docker.sock:/var/run/docker.sock` is required.
> This lets the host app spawn the `sentinelai-sandbox` container for malware isolation.

---

## Step 5 — Batch Analysis (Multiple Files)

```bash
# Analyze all samples in the data/samples/ directory
python3 batch_analyze.py
```

---

## Project Structure

```
SentinelAI/
├── app/core/               # All monitoring modules
│   ├── runtime_observer.py     # Main orchestrator
│   ├── sandbox_runner.py       # Docker sandbox execution
│   ├── process_monitor.py      # Process tracking
│   ├── file_monitor.py         # File system monitoring
│   ├── network_monitor.py      # Network connection tracking
│   ├── suspicious_behavior_detector.py
│   ├── malware_classifier.py   # ML-based classification
│   ├── html_report_generator.py
│   └── llm_report_generator.py # Gemini AI analysis
├── data/samples/           # Test malware samples
├── reports/                # Generated HTML + JSON reports (auto-created)
├── demo.py                 # Quick single-file scan
├── batch_analyze.py        # Batch scan multiple files
├── Dockerfile              # Host app image
├── Dockerfile.sandbox      # Sandbox image (Wine + strace)
└── requirements.txt
```

---

## How It Works

```
[Your File] → demo.py → RuntimeObserver
                              ↓
                    SandboxRunner (Docker)
                    └── sentinelai-sandbox container
                        ├── Wine (for .exe/.dll)
                        └── strace (syscall capture)
                              ↓
              ┌───────────────────────────────┐
              │  Parallel Monitors            │
              │  • ProcessMonitor             │
              │  • FileMonitor                │
              │  • NetworkMonitor             │
              │  • PersistenceMonitor         │
              │  • ConfigMonitor              │
              └───────────────────────────────┘
                              ↓
              MalwareClassifier + LLM Analysis
                              ↓
              HTML Report → reports/*.html
```

---

## Supported File Types

| Extension | Handler |
|---|---|
| `.py` | Python 3 |
| `.exe`, `.com`, `.dll` | Wine (inside sandbox) |
| `.js` | Node.js |
| `.ps1` | PowerShell |
| `.bat`, `.cmd` | cmd.exe |

---

## Troubleshooting

**"sentinelai-sandbox image not found"**
→ Make sure you ran `docker load < sentinelai-sandbox.tar.gz`

**"Docker daemon not running"**
→ Open Docker Desktop and wait for it to fully start

**"Permission denied on docker.sock"**
→ On Linux: `sudo chmod 666 /var/run/docker.sock`
