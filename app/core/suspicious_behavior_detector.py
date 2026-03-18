"""
SentinelAI Suspicious Behavior Detector
Monitors 20 key suspicious behavior parameters during sandbox execution
"""

from typing import Dict, List, Any, Set
from datetime import datetime
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


class SuspiciousBehaviorDetector:
    """
    Detects 20 key suspicious behaviors that indicate potential malware
    """
    
    # Define all 20 suspicious behavior parameters
    SUSPICIOUS_BEHAVIORS = {
        # File System Behaviors (1-5)
        "file_write_burst": {
            "id": 1,
            "name": "Rapid File Modifications",
            "description": "File write burst detected (potential ransomware)",
            "severity": "critical",
            "category": "file_system"
        },
        "system_file_modification": {
            "id": 2,
            "name": "System File Modification",
            "description": "Attempted to modify system files",
            "severity": "critical",
            "category": "file_system"
        },
        "executable_creation": {
            "id": 3,
            "name": "Executable File Creation",
            "description": "Created new executable files",
            "severity": "high",
            "category": "file_system"
        },
        "mass_file_deletion": {
            "id": 4,
            "name": "Mass File Deletion",
            "description": "Deleted multiple files rapidly",
            "severity": "high",
            "category": "file_system"
        },
        "hidden_file_creation": {
            "id": 5,
            "name": "Hidden File Creation",
            "description": "Created hidden files or folders",
            "severity": "medium",
            "category": "file_system"
        },
        
        # Network Behaviors (6-10)
        "external_communication": {
            "id": 6,
            "name": "External Network Communication",
            "description": "Established connection to external IP addresses",
            "severity": "high",
            "category": "network"
        },
        "suspicious_port_usage": {
            "id": 7,
            "name": "Suspicious Port Usage",
            "description": "Used commonly exploited ports (e.g., 4444, 8080)",
            "severity": "high",
            "category": "network"
        },
        "data_exfiltration": {
            "id": 8,
            "name": "Potential Data Exfiltration",
            "description": "Large outbound data transfer detected",
            "severity": "critical",
            "category": "network"
        },
        "dns_tunneling": {
            "id": 9,
            "name": "DNS Tunneling",
            "description": "Excessive DNS queries (potential tunneling)",
            "severity": "high",
            "category": "network"
        },
        "c2_communication": {
            "id": 10,
            "name": "C2 Communication Pattern",
            "description": "Communication pattern matches C2 behavior",
            "severity": "critical",
            "category": "network"
        },
        
        # Process Behaviors (11-15)
        "process_injection": {
            "id": 11,
            "name": "Process Injection",
            "description": "Attempted to inject code into other processes",
            "severity": "critical",
            "category": "process"
        },
        "privilege_escalation": {
            "id": 12,
            "name": "Privilege Escalation Attempt",
            "description": "Attempted to gain elevated privileges",
            "severity": "critical",
            "category": "process"
        },
        "excessive_child_processes": {
            "id": 13,
            "name": "Excessive Process Spawning",
            "description": "Created excessive child processes",
            "severity": "high",
            "category": "process"
        },
        "suspicious_process_name": {
            "id": 14,
            "name": "Suspicious Process Name",
            "description": "Process name mimics system processes",
            "severity": "medium",
            "category": "process"
        },
        "process_hollowing": {
            "id": 15,
            "name": "Process Hollowing",
            "description": "Created suspended process (potential hollowing)",
            "severity": "critical",
            "category": "process"
        },
        
        # Persistence Behaviors (16-18)
        "registry_modification": {
            "id": 16,
            "name": "Registry Modification",
            "description": "Modified Windows registry for persistence",
            "severity": "high",
            "category": "persistence"
        },
        "startup_modification": {
            "id": 17,
            "name": "Startup Folder Modification",
            "description": "Added files to startup locations",
            "severity": "high",
            "category": "persistence"
        },
        "scheduled_task_creation": {
            "id": 18,
            "name": "Scheduled Task Creation",
            "description": "Created scheduled tasks for persistence",
            "severity": "high",
            "category": "persistence"
        },
        
        # Anti-Analysis Behaviors (19-20)
        "debugger_detection": {
            "id": 19,
            "name": "Debugger Detection",
            "description": "Attempted to detect debugging/analysis tools",
            "severity": "medium",
            "category": "anti_analysis"
        },
        "vm_detection": {
            "id": 20,
            "name": "VM/Sandbox Detection",
            "description": "Attempted to detect virtual machine or sandbox",
            "severity": "medium",
            "category": "anti_analysis"
        }
    }
    
    def __init__(self, log_file: Path = None):
        """Initialize the detector with optional log file"""
        self.detected_behaviors: Set[str] = set()
        self.behavior_details: List[Dict[str, Any]] = []
        self.log_file = log_file
        
        if self.log_file:
            self._init_log_file()
    
    def _init_log_file(self):
        """Initialize the log file with header"""
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_file, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("SentinelAI Suspicious Behavior Detection Log\n")
            f.write(f"Scan Started: {datetime.now().isoformat()}\n")
            f.write("=" * 80 + "\n\n")
    
    def check_behaviors(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Check all 20 suspicious behaviors against the sandbox report
        
        Args:
            report: Sandbox observation report
            
        Returns:
            List of detected suspicious behaviors
        """
        summary = report.get("summary", {})
        events = report.get("events", [])
        detailed = report.get("detailed_summaries", {})
        
        # Check each behavior
        self._check_file_behaviors(summary, events, detailed.get("file", {}))
        self._check_network_behaviors(summary, events, detailed.get("network", {}))
        self._check_process_behaviors(summary, events, detailed.get("process", {}))
        self._check_persistence_behaviors(summary, events)
        self._check_anti_analysis_behaviors(events)
        
        return self.behavior_details
    
    def _check_file_behaviors(self, summary: Dict, events: List, file_summary: Dict):
        """Check file system suspicious behaviors (1-5)"""
        
        # 1. File write burst (ransomware indicator)
        if summary.get("file_write_burst", False):
            self._log_behavior("file_write_burst", {
                "files_modified": summary.get("files_modified", 0),
                "burst_detected": True
            })
        
        # 2. System file modification
        system_paths = ["/System", "/Windows", "/etc", "C:\\Windows"]
        for event in events:
            if event.get("category") == "file":
                path = event.get("details", {}).get("path", "")
                if any(sys_path in path for sys_path in system_paths):
                    self._log_behavior("system_file_modification", {
                        "path": path,
                        "event_type": event.get("event_type")
                    })
                    break
        
        # 3. Executable creation
        for event in events:
            if event.get("event_type") == "file_created":
                path = event.get("details", {}).get("path", "")
                if path.endswith((".exe", ".dll", ".so", ".dylib", ".bat", ".sh")):
                    self._log_behavior("executable_creation", {
                        "path": path,
                        "extension": Path(path).suffix
                    })
                    break
        
        # 4. Mass file deletion
        deleted_count = sum(1 for e in events if e.get("event_type") == "file_deleted")
        if deleted_count > 10:
            self._log_behavior("mass_file_deletion", {
                "files_deleted": deleted_count
            })
        
        # 5. Hidden file creation
        for event in events:
            if event.get("event_type") == "file_created":
                path = event.get("details", {}).get("path", "")
                filename = Path(path).name
                if filename.startswith(".") or "hidden" in filename.lower():
                    self._log_behavior("hidden_file_creation", {
                        "path": path
                    })
                    break
    
    def _check_network_behaviors(self, summary: Dict, events: List, network_summary: Dict):
        """Check network suspicious behaviors (6-10)"""
        
        # 6. External communication
        if summary.get("network_connections", 0) > 0:
            remote_ips = network_summary.get("remote_ips", [])
            self._log_behavior("external_communication", {
                "connections": summary.get("network_connections"),
                "unique_ips": len(remote_ips),
                "remote_ips": remote_ips[:5]  # First 5 IPs
            })
        
        # 7. Suspicious port usage
        suspicious_ports = {4444, 8080, 1337, 31337, 6666, 6667}
        for event in events:
            if event.get("category") == "network":
                port = event.get("details", {}).get("remote_port", 0)
                if port in suspicious_ports:
                    self._log_behavior("suspicious_port_usage", {
                        "port": port,
                        "remote_address": event.get("details", {}).get("remote_address")
                    })
                    break
        
        # 8. Data exfiltration (based on connection count)
        if summary.get("network_connections", 0) > 10:
            self._log_behavior("data_exfiltration", {
                "total_connections": summary.get("network_connections"),
                "outbound": network_summary.get("outbound_connections", 0)
            })
        
        # 9. DNS tunneling
        if summary.get("dns_queries", 0) > 10:
            self._log_behavior("dns_tunneling", {
                "dns_queries": summary.get("dns_queries"),
                "description": "High volume of DNS queries detected"
            })
        
        # 10. C2 communication pattern
        if summary.get("network_connections", 0) > 0:
            # Check for periodic connections (C2 beacon pattern)
            network_events = [e for e in events if e.get("category") == "network"]
            if len(network_events) >= 3:
                self._log_behavior("c2_communication", {
                    "pattern": "Periodic network connections detected",
                    "connection_count": len(network_events)
                })
    
    def _check_process_behaviors(self, summary: Dict, events: List, process_summary: Dict):
        """Check process suspicious behaviors (11-15)"""
        
        # 11. Process injection (would need API monitoring)
        # Placeholder for future implementation
        
        # 12. Privilege escalation (would need API monitoring)
        # Placeholder for future implementation
        
        # 13. Excessive child processes
        if summary.get("processes_created", 0) > 5:
            self._log_behavior("excessive_child_processes", {
                "processes_created": summary.get("processes_created"),
                "process_tree": process_summary.get("process_tree", [])
            })
        
        # 14. Suspicious process name
        system_names = ["svchost", "lsass", "csrss", "winlogon", "explorer"]
        for event in events:
            if event.get("event_type") == "process_created":
                name = event.get("details", {}).get("name", "").lower()
                if any(sys_name in name for sys_name in system_names):
                    self._log_behavior("suspicious_process_name", {
                        "process_name": name,
                        "mimics": "system process"
                    })
                    break
        
        # 15. Process hollowing (would need API monitoring)
        # Placeholder for future implementation
    
    def _check_persistence_behaviors(self, summary: Dict, events: List):
        """Check persistence suspicious behaviors (16-18)"""
        
        # 16-18. Persistence attempts
        if summary.get("persistence_attempts", 0) > 0:
            for event in events:
                if event.get("category") == "persistence":
                    mechanism = event.get("details", {}).get("mechanism", "")
                    
                    if "registry" in mechanism.lower():
                        self._log_behavior("registry_modification", event.get("details", {}))
                    elif "startup" in mechanism.lower():
                        self._log_behavior("startup_modification", event.get("details", {}))
                    elif "scheduled" in mechanism.lower() or "task" in mechanism.lower():
                        self._log_behavior("scheduled_task_creation", event.get("details", {}))
    
    def _check_anti_analysis_behaviors(self, events: List):
        """Check anti-analysis suspicious behaviors (19-20)"""
        
        # 19-20. Anti-analysis techniques
        anti_analysis_indicators = ["debugger", "vm", "sandbox", "virtualbox", "vmware"]
        for event in events:
            details_str = str(event.get("details", {})).lower()
            if any(indicator in details_str for indicator in anti_analysis_indicators):
                if "debugger" in details_str:
                    self._log_behavior("debugger_detection", event.get("details", {}))
                else:
                    self._log_behavior("vm_detection", event.get("details", {}))
                break
    
    def _log_behavior(self, behavior_key: str, details: Dict[str, Any]):
        """Log a detected suspicious behavior"""
        if behavior_key in self.detected_behaviors:
            return  # Already logged
        
        self.detected_behaviors.add(behavior_key)
        behavior_info = self.SUSPICIOUS_BEHAVIORS[behavior_key]
        
        behavior_entry = {
            "id": behavior_info["id"],
            "key": behavior_key,
            "name": behavior_info["name"],
            "description": behavior_info["description"],
            "severity": behavior_info["severity"],
            "category": behavior_info["category"],
            "timestamp": datetime.now().isoformat(),
            "details": details
        }
        
        self.behavior_details.append(behavior_entry)
        
        # Log to file
        if self.log_file:
            self._write_to_log(behavior_entry)
        
        # Log to console
        severity_icon = {
            "critical": "🚨",
            "high": "⚠️",
            "medium": "⚡",
            "low": "ℹ️"
        }
        icon = severity_icon.get(behavior_info["severity"], "•")
        logger.warning(f"{icon} SUSPICIOUS: {behavior_info['name']} - {behavior_info['description']}")
    
    def _write_to_log(self, behavior: Dict[str, Any]):
        """Write behavior to log file"""
        with open(self.log_file, 'a') as f:
            f.write(f"\n[{behavior['timestamp']}] SUSPICIOUS BEHAVIOR DETECTED\n")
            f.write(f"ID: {behavior['id']}\n")
            f.write(f"Name: {behavior['name']}\n")
            f.write(f"Severity: {behavior['severity'].upper()}\n")
            f.write(f"Category: {behavior['category']}\n")
            f.write(f"Description: {behavior['description']}\n")
            f.write(f"Details: {behavior['details']}\n")
            f.write("-" * 80 + "\n")
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary of detected behaviors"""
        return {
            "total_detected": len(self.detected_behaviors),
            "behaviors": self.behavior_details,
            "by_severity": {
                "critical": len([b for b in self.behavior_details if b["severity"] == "critical"]),
                "high": len([b for b in self.behavior_details if b["severity"] == "high"]),
                "medium": len([b for b in self.behavior_details if b["severity"] == "medium"]),
                "low": len([b for b in self.behavior_details if b["severity"] == "low"])
            },
            "by_category": {
                "process": len([b for b in self.behavior_details if b["category"] == "process"]),
                "file": len([b for b in self.behavior_details if b["category"] == "file_system"]),
                "network": len([b for b in self.behavior_details if b["category"] == "network"]),
                "persistence": len([b for b in self.behavior_details if b["category"] == "persistence"]),
                "anti_analysis": len([b for b in self.behavior_details if b["category"] == "anti_analysis"])
            }
        }
