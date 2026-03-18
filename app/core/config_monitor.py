"""
SentinelAI Configuration Change Monitor
Detects modifications to system/application configuration files during execution.
Tracks changes to .plist, .ini, .cfg, .conf, .reg, .xml, .json files in sensitive paths.
"""

import uuid
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any
import logging

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent

from .config import MONITORED_DIRS, CONFIG_FILE_EXTENSIONS

logging.basicConfig(level=logging.WARNING, format='%(message)s')
logger = logging.getLogger(__name__)


class ConfigEventHandler(FileSystemEventHandler):
    """Handles modification events for configuration files"""

    def __init__(self):
        super().__init__()
        self.events: List[Dict[str, Any]] = []

    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory:
            self._check_and_record(event.src_path, "config_file_modified")

    def on_created(self, event: FileSystemEvent):
        if not event.is_directory:
            self._check_and_record(event.src_path, "config_file_created")

    def _check_and_record(self, file_path: str, event_type: str):
        path = Path(file_path)
        # Only care about config file extensions
        if path.suffix.lower() not in CONFIG_FILE_EXTENSIONS:
            return

        entry = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "category": "config",
            "severity": "high",
            "details": {
                "path": str(path),
                "name": path.name,
                "extension": path.suffix,
                "directory": str(path.parent),
                "description": (
                    f"A configuration file ({path.suffix}) was {'created' if 'created' in event_type else 'modified'} "
                    "during sandbox execution. Malware often modifies config files "
                    "to alter system behavior or establish persistence."
                ),
            }
        }
        self.events.append(entry)
        logger.warning(f"⚙️  CONFIG CHANGE: {path.name} ({path.suffix})")

    def get_events(self) -> List[Dict[str, Any]]:
        return self.events


class ConfigMonitor:
    """Monitors file system for config file changes during sandbox execution"""

    def __init__(self, observer: Observer = None):
        self.handler = ConfigEventHandler()
        self.observer = observer or Observer()
        self.own_observer = observer is None
        self.monitoring = False

    def start_monitoring(self):
        """Start monitoring for config file changes"""
        for directory in MONITORED_DIRS:
            dir_path = Path(directory)
            if dir_path.exists():
                try:
                    self.observer.schedule(self.handler, str(dir_path), recursive=True)
                except Exception:
                    pass

        if self.own_observer:
            self.observer.start()
        self.monitoring = True
        logger.info("⚙️  Configuration change monitoring started")

    def stop_monitoring(self):
        """Stop monitoring"""
        if self.own_observer:
            self.observer.stop()
            self.observer.join(timeout=2)
        self.monitoring = False
        logger.info(f"🛑 Config monitoring stopped. Captured {len(self.handler.events)} events")

    def get_events(self) -> List[Dict[str, Any]]:
        return self.handler.get_events()

    def get_summary(self) -> Dict[str, Any]:
        events = self.handler.get_events()
        ext_counts: Dict[str, int] = {}
        for e in events:
            ext = e["details"].get("extension", "unknown")
            ext_counts[ext] = ext_counts.get(ext, 0) + 1
        return {
            "total_config_changes": len(events),
            "files_created": len([e for e in events if "created" in e["event_type"]]),
            "files_modified": len([e for e in events if "modified" in e["event_type"]]),
            "by_extension": ext_counts,
        }
