"""
SentinelAI Persistence Monitor
Docker-safe and cross-platform persistence detection.
"""

import uuid
import platform
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any
import logging

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent

logging.basicConfig(
    level=logging.WARNING,
    format='%(message)s'
)

logger = logging.getLogger(__name__)


def get_safe_persistence_dirs() -> List[Path]:
    """
    Generate persistence directories safely
    depending on environment.
    """

    home = Path.home()

    # Inside Docker
    if Path("/.dockerenv").exists():

        return [
            home / ".config" / "autostart",
            home / ".local" / "share",
            home / "startup_sim",
            home / "cron_sim"
        ]

    system = platform.system()

    # macOS
    if system == "Darwin":

        return [
            home / "Library" / "LaunchAgents",
            home / "Library" / "LaunchDaemons"
        ]

    # Linux
    elif system == "Linux":

        return [
            home / ".config" / "autostart",
            home / ".local" / "share"
        ]

    # Windows fallback
    else:

        return [
            home / "startup_sim"
        ]


class PersistenceEventHandler(
    FileSystemEventHandler
):

    def __init__(self):

        super().__init__()

        self.events: List[
            Dict[str, Any]
        ] = []

    def on_created(
        self,
        event: FileSystemEvent
    ):

        if not event.is_directory:

            self._record(
                event.src_path,
                "file_created_in_startup"
            )

    def on_modified(
        self,
        event: FileSystemEvent
    ):

        if not event.is_directory:

            self._record(
                event.src_path,
                "file_modified_in_startup"
            )

    def _record(
        self,
        file_path: str,
        event_type: str
    ):

        path = Path(
            file_path
        )

        entry = {
            "event_id": str(
                uuid.uuid4()
            ),

            "timestamp": (
                datetime.now().isoformat()
            ),

            "event_type": event_type,

            "category": (
                "persistence"
            ),

            "severity": (
                "critical"
            ),

            "details": {
                "path": str(path),

                "name": path.name,

                "directory": str(
                    path.parent
                ),

                "description": (
                    "Persistence file detected."
                )
            }
        }

        self.events.append(
            entry
        )

        logger.warning(
            f"🚨 PERSISTENCE: {path.name}"
        )

    def get_events(
        self
    ):

        return self.events


class PersistenceMonitor:

    def __init__(
        self,
        observer=None
    ):

        self.handler = (
            PersistenceEventHandler()
        )

        self.observer = (
            observer or Observer()
        )

        self.own_observer = (
            observer is None
        )

        self.monitoring = False

        self._dirs_monitored = []

        # SAFE directories
        self.persistence_dirs = (
            get_safe_persistence_dirs()
        )

    def start_monitoring(
        self
    ):

        for dir_path in (
            self.persistence_dirs
        ):

            try:

                # Create safe folder
                dir_path.mkdir(
                    parents=True,
                    exist_ok=True
                )

                # Watch folder
                self.observer.schedule(
                    self.handler,
                    str(dir_path),
                    recursive=True
                )

                self._dirs_monitored.append(
                    str(dir_path)
                )

            except Exception as e:

                logger.warning(
                    f"⚠ Could not watch {dir_path}: {e}"
                )

        if self.own_observer:

            self.observer.start()

        self.monitoring = True

    def stop_monitoring(
        self
    ):

        if self.own_observer:

            self.observer.stop()

            self.observer.join(
                timeout=2
            )

        self.monitoring = False

    def get_events(
        self
    ):

        return (
            self.handler.get_events()
        )

    def get_summary(
        self
    ):

        events = (
            self.handler.get_events()
        )

        return {
            "total_persistence_attempts": len(
                events
            ),

            "startup_files_created": len([
                e for e in events
                if e["event_type"] ==
                "file_created_in_startup"
            ]),

            "startup_files_modified": len([
                e for e in events
                if e["event_type"] ==
                "file_modified_in_startup"
            ]),

            "monitored_locations": (
                self._dirs_monitored
            )
        }