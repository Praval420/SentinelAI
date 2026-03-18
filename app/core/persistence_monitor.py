"""
SentinelAI Persistence Monitor
Detects attempts by a process to establish persistence on the host system.
Monitors startup folders, LaunchAgents (macOS), and cron-like locations.
"""

import os
import time
import uuid
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Set
import logging

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent

from .config import PERSISTENCE_DIRS, SEVERITY_RULES

logging.basicConfig(level=logging.WARNING, format='%(message)s')
logger = logging.getLogger(__name__)


class PersistenceEventHandler(FileSystemEventHandler):
    """Handles file system events in persistence-sensitive locations"""

    def __init__(self):
        super().__init__()
        self.events: List[Dict[str, Any]] = []

    def on_created(self, event: FileSystemEvent):
        if not event.is_directory:
            self._record(event.src_path, "file_created_in_startup")

    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory:
            self._record(event.src_path, "file_modified_in_startup")

    def _record(self, file_path: str, event_type: str):
        path = Path(file_path)
        entry = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "category": "persistence",
            "severity": "critical",
            "details": {
                "path": str(path),
                "name": path.name,
                "directory": str(path.parent),
                "description": (
                    "A file was written to a system startup/autorun location. "
                    "This is a strong indicator of persistence attempt."
                ),
            }
        }
        self.events.append(entry)
        logger.warning(f"🚨 PERSISTENCE ATTEMPT: {path.name} in {path.parent}")

    def get_events(self) -> List[Dict[str, Any]]:
        return self.events


class PersistenceMonitor:
    """Monitors persistence-sensitive directories for unauthorized file writes"""

    def __init__(self, observer: Observer = None):
        self.handler = PersistenceEventHandler()
        self.observer = observer or Observer()
        self.own_observer = observer is None
        self.monitoring = False
        self._dirs_monitored: List[str] = []

    def start_monitoring(self):
        """Start watching all persistence-sensitive directories"""
        for directory in PERSISTENCE_DIRS:
            dir_path = Path(directory)
            # Create the directory if it doesn't exist (common for LaunchAgents)
            dir_path.mkdir(parents=True, exist_ok=True)
            try:
                self.observer.schedule(self.handler, str(dir_path), recursive=True)
                self._dirs_monitored.append(str(dir_path))
                logger.info(f"🔒 Persistence monitoring: {dir_path}")
            except Exception as e:
                logger.warning(f"⚠️  Could not watch {dir_path}: {e}")

        if self.own_observer:
            self.observer.start()
        self.monitoring = True
        logger.info(f"🔒 Persistence monitoring started ({len(self._dirs_monitored)} locations)")

    def stop_monitoring(self):
        """Stop monitoring"""
        if self.own_observer:
            self.observer.stop()
            self.observer.join(timeout=2)
        self.monitoring = False
        logger.info(f"🛑 Persistence monitoring stopped. Captured {len(self.handler.events)} events")

    def get_events(self) -> List[Dict[str, Any]]:
        return self.handler.get_events()

    def get_summary(self) -> Dict[str, Any]:
        events = self.handler.get_events()
        return {
            "total_persistence_attempts": len(events),
            "startup_files_created": len([e for e in events if e["event_type"] == "file_created_in_startup"]),
            "startup_files_modified": len([e for e in events if e["event_type"] == "file_modified_in_startup"]),
            "monitored_locations": self._dirs_monitored,
        }
