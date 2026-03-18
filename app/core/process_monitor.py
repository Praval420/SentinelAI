"""
SentinelAI Process Monitor
Tracks process creation, termination, and process tree relationships
"""

import psutil
import time
from datetime import datetime
from typing import List, Dict, Any, Set
import logging
import uuid

from .config import PROCESS_POLL_INTERVAL, SEVERITY_RULES

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ProcessMonitor:
    """Monitors process activity during sandbox execution"""
    
    def __init__(self, root_pid: int):
        """
        Initialize process monitor
        
        Args:
            root_pid: PID of the main process to monitor
        """
        self.root_pid = root_pid
        self.tracked_pids: Set[int] = {root_pid}
        self.events: List[Dict[str, Any]] = []
        self.process_info: Dict[int, Dict[str, Any]] = {}
        self.monitoring = False
        
    def start_monitoring(self):
        """Start monitoring process activity"""
        self.monitoring = True
        logger.info(f"👁️  Process monitoring started for PID {self.root_pid}")
        
        # Record initial process
        try:
            root_proc = psutil.Process(self.root_pid)
            self._record_process_creation(root_proc, is_root=True)
        except psutil.NoSuchProcess:
            logger.error(f"❌ Root process {self.root_pid} not found")
    
    def poll(self):
        """Poll for new child processes"""
        if not self.monitoring:
            return
        
        try:
            root_proc = psutil.Process(self.root_pid)
            children = root_proc.children(recursive=True)
            
            # Check for new processes
            for child in children:
                if child.pid not in self.tracked_pids:
                    self._record_process_creation(child)
                    self.tracked_pids.add(child.pid)
            
            # Check for terminated processes
            terminated = []
            for pid in self.tracked_pids:
                if not psutil.pid_exists(pid):
                    self._record_process_termination(pid)
                    terminated.append(pid)
            
            # Remove terminated processes
            for pid in terminated:
                self.tracked_pids.discard(pid)
                
        except psutil.NoSuchProcess:
            # Root process terminated
            self.monitoring = False
            logger.info("✅ Root process terminated")
    
    def stop_monitoring(self):
        """Stop monitoring and record any remaining terminations"""
        self.monitoring = False
        
        # Record termination of any still-tracked processes
        for pid in list(self.tracked_pids):
            if pid != self.root_pid:  # Don't double-record root
                self._record_process_termination(pid)
        
        logger.info(f"🛑 Process monitoring stopped. Captured {len(self.events)} events")
    
    def _record_process_creation(self, process: psutil.Process, is_root: bool = False):
        """Record a process creation event"""
        try:
            proc_info = {
                "pid": process.pid,
                "name": process.name(),
                "cmdline": ' '.join(process.cmdline()),
                "parent_pid": process.ppid(),
                "create_time": datetime.fromtimestamp(process.create_time()).isoformat(),
                "is_root": is_root,
            }
            
            self.process_info[process.pid] = proc_info
            
            event = {
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.now().isoformat(),
                "event_type": "process_created",
                "category": "process",
                "severity": "low" if is_root else SEVERITY_RULES["process_created"],
                "details": proc_info
            }
            
            self.events.append(event)
            
            if not is_root:
                logger.info(f"🆕 New process: {proc_info['name']} (PID: {process.pid})")
            
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            logger.warning(f"⚠️  Could not record process {process.pid}: {str(e)}")
    
    def _record_process_termination(self, pid: int):
        """Record a process termination event"""
        proc_info = self.process_info.get(pid, {"pid": pid, "name": "Unknown"})
        
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(),
            "event_type": "process_terminated",
            "category": "process",
            "severity": SEVERITY_RULES["process_terminated"],
            "details": {
                "pid": pid,
                "name": proc_info.get("name", "Unknown"),
                "parent_pid": proc_info.get("parent_pid"),
            }
        }
        
        self.events.append(event)
        logger.info(f"💀 Process terminated: {proc_info.get('name')} (PID: {pid})")
    
    def get_events(self) -> List[Dict[str, Any]]:
        """Get all recorded events"""
        return self.events
    
    def get_process_tree(self) -> List[Dict[str, Any]]:
        """Get the complete process tree"""
        return list(self.process_info.values())
    
    def get_summary(self) -> Dict[str, Any]:
        """Get monitoring summary"""
        return {
            "total_processes": len(self.process_info),
            "processes_created": len([e for e in self.events if e["event_type"] == "process_created"]) - 1,  # Exclude root
            "processes_terminated": len([e for e in self.events if e["event_type"] == "process_terminated"]),
            "process_tree": self.get_process_tree()
        }


if __name__ == "__main__":
    # Test with current process
    import os
    
    monitor = ProcessMonitor(os.getpid())
    monitor.start_monitoring()
    
    print("Monitoring for 5 seconds...")
    for _ in range(10):
        monitor.poll()
        time.sleep(0.5)
    
    monitor.stop_monitoring()
    
    print("\n" + "="*60)
    print("PROCESS MONITORING SUMMARY")
    print("="*60)
    summary = monitor.get_summary()
    for key, value in summary.items():
        if key != "process_tree":
            print(f"{key}: {value}")
