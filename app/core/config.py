"""
SentinelAI Configuration
Centralized configuration for sandbox execution and monitoring
"""

import os
from pathlib import Path

# Base directories
BASE_DIR = Path(__file__).parent.parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = DATA_DIR / "logs"
QUARANTINE_DIR = DATA_DIR / "quarantine"

# Create directories if they don't exist
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

# ============================================================================
# LLM Configuration
# ============================================================================
ENABLE_LLM_ANALYSIS = os.getenv("SENTINELAI_ENABLE_LLM", "false").lower() == "true"
LLM_API_KEY = os.getenv("OPENAI_API_KEY", None)
LLM_MODEL = os.getenv("SENTINELAI_LLM_MODEL", "gpt-4")

# ============================================================================
# Logging Configuration
# ============================================================================
ENABLE_BEHAVIOR_LOGGING = True  # Always log suspicious behaviors
BEHAVIOR_LOG_FORMAT = "detailed"  # "detailed" or "simple"

# Execution settings
EXECUTION_TIMEOUT = 20  # seconds
GRACEFUL_SHUTDOWN_TIMEOUT = 3  # seconds before forceful termination

# Monitoring settings
NETWORK_POLL_INTERVAL = 0.5  # seconds
PROCESS_POLL_INTERVAL = 0.5  # seconds
FILE_WRITE_BURST_THRESHOLD = 10  # files modified within burst window
FILE_WRITE_BURST_WINDOW = 2  # seconds

import tempfile

# Monitored directories (relative to system)
MONITORED_DIRS = [
    os.path.expanduser("~/Desktop"),
    os.path.expanduser("~/Documents"),
    tempfile.gettempdir(),
    os.path.expandvars("%TEMP%") if os.name == 'nt' else "/tmp",
    os.path.expandvars("%APPDATA%") if os.name == 'nt' else os.path.expanduser("~/.config"),
]

# Windows-specific monitored locations
if os.name == 'nt':
    STARTUP_FOLDERS = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
    ]
    
    REGISTRY_RUN_KEYS = [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ]

    PERSISTENCE_DIRS = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu"),
    ]
else:
    STARTUP_FOLDERS = []
    REGISTRY_RUN_KEYS = []

    # macOS persistence locations
    PERSISTENCE_DIRS = [
        os.path.expanduser("~/Library/LaunchAgents"),
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        os.path.expanduser("~/.config/autostart"),  # Linux fallback
    ]

# Output paths (legacy compatibility)
PROJECT_ROOT = BASE_DIR
SAMPLES_DIR = DATA_DIR / "samples"

# Create directories if they don't exist
for directory in [DATA_DIR, LOGS_DIR, REPORTS_DIR, QUARANTINE_DIR, SAMPLES_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Event severity thresholds
SEVERITY_RULES = {
    "process_created": "medium",
    "process_terminated": "low",
    "file_created": "low",
    "file_modified": "low",
    "file_deleted": "medium",
    "network_connection": "high",
    "persistence_attempt": "critical",
    "registry_modified": "high",
}

# Risk indicator thresholds
RISK_THRESHOLDS = {
    "processes_created": 5,  # More than 5 child processes = suspicious
    "network_connections": 1,  # Any network connection = suspicious
    "persistence_attempts": 1,  # Any persistence = critical
    "files_modified": 20,  # More than 20 files = suspicious
}

# ============================================================================
# Network Monitoring
# ============================================================================
DNS_PORT = 53  # UDP port for DNS detection

# ============================================================================
# Configuration Change Monitoring
# ============================================================================
CONFIG_FILE_EXTENSIONS = [
    ".plist", ".ini", ".cfg", ".conf", ".config",
    ".reg", ".xml", ".json", ".yaml", ".yml",
]

# Supported file types and their interpreters
import shutil
import platform

# Detect if wine64 is available (for running .exe on macOS/Linux)
has_wine = shutil.which("wine64") is not None
is_mac = platform.system() == "Darwin"

FILE_TYPE_HANDLERS = {
    ".exe": ["wine64"] if (is_mac and has_wine) else None,
    ".bat": ["cmd.exe", "/c"],
    ".cmd": ["cmd.exe", "/c"],
    ".ps1": ["powershell.exe", "-ExecutionPolicy", "Bypass", "-File"],
    ".py": ["python3"],
    ".js": ["node"],
    ".vbs": ["cscript.exe", "//NoLogo"],
    "": None,  # Extensionless binary (macOS compiled executables)
}

# Safe execution mode (for testing)
SAFE_MODE = True  # Set to False for actual malware analysis
