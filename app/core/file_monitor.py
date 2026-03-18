"""
SentinelAI File System Monitor
Tracks file creation, modification, and deletion using watchdog
"""

import time
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
import logging
import uuid
from collections import deque

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent

from .config import (
    MONITORED_DIRS,
    SEVERITY_RULES,
    FILE_WRITE_BURST_THRESHOLD,
    FILE_WRITE_BURST_WINDOW
)

logging.basicConfig(level=logging.WARNING, format='%(message)s')
logger = logging.getLogger(__name__)


class SandboxFileHandler(FileSystemEventHandler):
    """Handles file system events during sandbox execution"""
    
    def __init__(self):
        super().__init__()
        self.events: List[Dict[str, Any]] = []
        self.recent_modifications = deque()  # For burst detection
        
    def on_created(self, event: FileSystemEvent):
        """Handle file creation"""
        if event.is_directory:
            return
        
        self._record_event("file_created", event.src_path)
    
    def on_modified(self, event: FileSystemEvent):
        """Handle file modification"""
        if event.is_directory:
            return
        
        self._record_event("file_modified", event.src_path)
        
        # Track for burst detection
        current_time = time.time()
        self.recent_modifications.append(current_time)
        
        # Remove old modifications outside the window
        while self.recent_modifications and \
              current_time - self.recent_modifications[0] > FILE_WRITE_BURST_WINDOW:
            self.recent_modifications.popleft()
    
    def on_deleted(self, event: FileSystemEvent):
        """Handle file deletion"""
        if event.is_directory:
            return
        
        self._record_event("file_deleted", event.src_path)
    
    def _record_event(self, event_type: str, file_path: str):
        """Record a file system event"""
        # Filter out noise (temp files, system files)
        if self._should_ignore(file_path):
            return
        
        path = Path(file_path)
        
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "category": "file",
            "severity": SEVERITY_RULES.get(event_type, "low"),
            "details": {
                "path": str(path),
                "name": path.name,
                "directory": str(path.parent),
                "extension": path.suffix,
            }
        }
        
        self.events.append(event)
        
        # Log with emoji
        emoji = {"file_created": "📄", "file_modified": "✏️", "file_deleted": "🗑️"}.get(event_type, "📁")
        logger.info(f"{emoji} {event_type}: {path.name}")
    
    def _should_ignore(self, file_path: str) -> bool:
        """Check if file should be ignored"""
        path = Path(file_path)
        
        # Ignore patterns
        ignore_patterns = [
            '.tmp', '.temp', '~', '.lock', '.swp',
            'Thumbs.db', '.DS_Store', 'desktop.ini'
        ]
        
        # Check if filename matches ignore patterns
        for pattern in ignore_patterns:
            if pattern in path.name.lower():
                return True
        
        return False
    
    def detect_file_write_burst(self) -> bool:
        """Detect if there's a file write burst (ransomware indicator)"""
        return len(self.recent_modifications) >= FILE_WRITE_BURST_THRESHOLD
    
    def get_events(self) -> List[Dict[str, Any]]:
        """Get all recorded events"""
        return self.events


class FileMonitor:
    """Monitors file system changes during sandbox execution"""
    
    def __init__(self, monitored_dirs: List[str] = None, observer: Observer = None):
        """
        Initialize file monitor
        
        Args:
            monitored_dirs: List of directories to monitor (defaults to config)
            observer: Optional shared watchdog Observer instance
        """
        self.monitored_dirs = monitored_dirs or MONITORED_DIRS
        self.handler = SandboxFileHandler()
        self.observer = observer or Observer()
        self.own_observer = observer is None
        self.monitoring = False
        
    def start_monitoring(self):
        """Start monitoring file system changes"""
        for directory in self.monitored_dirs:
            dir_path = Path(directory)
            if dir_path.exists():
                self.observer.schedule(self.handler, str(dir_path), recursive=True)
                logger.info(f"👁️  Monitoring directory: {dir_path}")
            else:
                logger.warning(f"⚠️  Directory not found: {dir_path}")
        
        if self.own_observer:
            self.observer.start()
        self.monitoring = True
        logger.info("📂 File system monitoring started")
    
    def stop_monitoring(self):
        """Stop monitoring file system changes"""
        if self.own_observer:
            self.observer.stop()
            self.observer.join(timeout=2)
        self.monitoring = False
        logger.info(f"🛑 File system monitoring stopped. Captured {len(self.handler.events)} events")
    
    def get_events(self) -> List[Dict[str, Any]]:
        """Get all recorded events"""
        return self.handler.get_events()
    
    def get_summary(self) -> Dict[str, Any]:
        """Get monitoring summary"""
        events = self.handler.get_events()
        
        return {
            "total_file_events": len(events),
            "files_created": len([e for e in events if e["event_type"] == "file_created"]),
            "files_modified": len([e for e in events if e["event_type"] == "file_modified"]),
            "files_deleted": len([e for e in events if e["event_type"] == "file_deleted"]),
            "file_write_burst_detected": self.handler.detect_file_write_burst(),
        }


if __name__ == "__main__":
    # Test file monitor
    import tempfile
    import os
    
    # Create a temp directory for testing
    with tempfile.TemporaryDirectory() as tmpdir:
        print(f"Testing file monitor in: {tmpdir}")
        
        monitor = FileMonitor(monitored_dirs=[tmpdir])
        monitor.start_monitoring()
        
        # Simulate file operations
        print("\nSimulating file operations...")
        for i in range(5):
            test_file = Path(tmpdir) / f"test_{i}.txt"
            test_file.write_text(f"Test content {i}")
            time.sleep(0.2)
        
        time.sleep(1)  # Let events process
        
        monitor.stop_monitoring()
        
        print("\n" + "="*60)
        print("FILE MONITORING SUMMARY")
        print("="*60)
        summary = monitor.get_summary()
        for key, value in summary.items():
            print(f"{key}: {value}")
