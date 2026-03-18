"""
SentinelAI Runtime Observer
Main orchestrator for sandbox monitoring - coordinates all monitoring modules
"""

import time
import uuid
import hashlib
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List, Optional
import logging
import json
from watchdog.observers import Observer

from .sandbox_runner import SandboxRunner
from .process_monitor import ProcessMonitor
from .file_monitor import FileMonitor
from .network_monitor import NetworkMonitor
from .persistence_monitor import PersistenceMonitor
from .config_monitor import ConfigMonitor
from .html_report_generator import HTMLReportGenerator
from .suspicious_behavior_detector import SuspiciousBehaviorDetector
from .config import (
    EXECUTION_TIMEOUT,
    PROCESS_POLL_INTERVAL,
    NETWORK_POLL_INTERVAL,
    RISK_THRESHOLDS,
    REPORTS_DIR,
    LOGS_DIR
)

logging.basicConfig(level=logging.WARNING, format='%(message)s')
logger = logging.getLogger(__name__)


class RuntimeObserver:
    """
    Runtime Observer - Orchestrates sandbox execution and monitoring
    Coordinates execution and all monitoring modules to generate comprehensive reports
    """
    
    def __init__(self, timeout: int = EXECUTION_TIMEOUT):
        """
        Initialize the RuntimeObserver
        
        Args:
            timeout: Maximum execution time in seconds
        """
        self.timeout = timeout
        self.scan_id = str(uuid.uuid4())
        self.runner: Optional[SandboxRunner] = None
        self.process_monitor: Optional[ProcessMonitor] = None
        self.file_monitor: Optional[FileMonitor] = None
        self.network_monitor: Optional[NetworkMonitor] = None
        self.persistence_monitor: Optional[PersistenceMonitor] = None
        self.config_monitor: Optional[ConfigMonitor] = None
        self.shared_observer: Optional[Observer] = None
        self.html_report_path: Optional[Path] = None
        
    def observe(self, file_path: str) -> Dict[str, Any]:
        """
        Execute file in sandbox and observe all behaviors
        
        Args:
            file_path: Path to file to execute
            
        Returns:
            Complete observation report as dictionary
        """
        file_path = Path(file_path).resolve()
        
        logger.info("="*70)
        logger.info(f"🔬 SANDBOX OBSERVATION STARTED")
        logger.info(f"📋 Scan ID: {self.scan_id}")
        logger.info(f"📄 File: {file_path.name}")
        logger.info("="*70)
        
        # Get file info
        file_info = self._get_file_info(file_path)
        file_hash = file_info["hash"] # Extract hash for _generate_report
        
        # Initialize sandbox runner
        self.runner = SandboxRunner(timeout=self.timeout)
        
        # Create shared filesystem observer
        self.shared_observer = Observer()
        
        # Start file system monitoring BEFORE execution
        self.file_monitor = FileMonitor(observer=self.shared_observer)
        self.file_monitor.start_monitoring()
        
        # Start persistence and config monitoring BEFORE execution
        self.persistence_monitor = PersistenceMonitor(observer=self.shared_observer)
        self.persistence_monitor.start_monitoring()
        
        self.config_monitor = ConfigMonitor(observer=self.shared_observer)
        self.config_monitor.start_monitoring()
        
        # Start the shared observer
        self.shared_observer.start()
        
        # We need to execute the file in a background thread so we can monitor it concurrently
        import threading
        
        exec_result = {}
        def run_sandbox():
            nonlocal exec_result
            try:
                exec_result = self.runner.execute(str(file_path))
            except Exception as e:
                exec_result = {"success": False, "error": str(e)}

        runner_thread = threading.Thread(target=run_sandbox)
        runner_thread.start()
        
        # Wait briefly for process to start
        time.sleep(0.5)
        
        # If execution failed immediately or couldn't get PID
        if not self.runner.pid:
            runner_thread.join()
            logger.error(f"❌ Execution failed to start or PID not available")
            self.file_monitor.stop_monitoring()
            return self._generate_error_report(file_info, exec_result if exec_result else {"error": "Failed to start process"})
        
        pid = self.runner.pid
        
        self.process_monitor = ProcessMonitor(pid)
        self.process_monitor.start_monitoring()
        
        self.network_monitor = NetworkMonitor(pid)
        self.network_monitor.start_monitoring()
        
        # Monitor during execution
        logger.info(f"\n👁️  Monitoring for {self.timeout} seconds...")
        start_time = time.time()
        poll_count = 0
        
        while time.time() - start_time < self.timeout:
            # Poll all monitors
            self.process_monitor.poll()
            self.network_monitor.poll()
            
            # Update tracked PIDs in network monitor
            for tracked_pid in self.process_monitor.tracked_pids:
                self.network_monitor.add_pid(tracked_pid)
                
            # Stop if process already finished
            if not runner_thread.is_alive():
                logger.info("✅ Process has exited naturally.")
                break
            
            time.sleep(min(PROCESS_POLL_INTERVAL, NETWORK_POLL_INTERVAL))
            poll_count += 1
            
            # Progress indicator every 5 seconds
            if poll_count % 10 == 0:
                elapsed = int(time.time() - start_time)
                logger.info(f"⏱️  {elapsed}s elapsed...")
        
        # Stop all monitoring
        logger.info("\n🛑 Stopping monitors...")
        self.process_monitor.stop_monitoring()
        self.network_monitor.stop_monitoring()
        self.file_monitor.stop_monitoring()
        self.persistence_monitor.stop_monitoring()
        self.config_monitor.stop_monitoring()
        
        # Stop and join the shared observer
        if self.shared_observer:
            self.shared_observer.stop()
            self.shared_observer.join(timeout=2)
        
        # Ensure runner thread finishes
        runner_thread.join(timeout=2.0)
        
        if not exec_result:
            exec_result = {
                "success": True, 
                "pid": pid,
                "start_time": self.runner.start_time.isoformat() if self.runner.start_time else None,
                "end_time": self.runner.end_time.isoformat() if self.runner.end_time else datetime.now().isoformat(),
                "duration": (datetime.now() - self.runner.start_time).total_seconds() if self.runner.start_time else 0,
                "terminated_forcefully": self.runner.terminated_forcefully
            }

        # Collect all events from monitors
        all_events = []
        all_events.extend(self.process_monitor.get_events())
        all_events.extend(self.file_monitor.get_events())
        all_events.extend(self.network_monitor.get_events())
        all_events.extend(self.persistence_monitor.get_events())
        all_events.extend(self.config_monitor.get_events())
        all_events.sort(key=lambda e: e["timestamp"]) # Sort events chronologically

        # Get summaries from each monitor
        process_summary = self.process_monitor.get_summary()
        file_summary = self.file_monitor.get_summary()
        network_summary = self.network_monitor.get_summary()
        persistence_summary = self.persistence_monitor.get_summary()
        config_summary = self.config_monitor.get_summary()
        
        # Generate report
        logger.info("\n📊 Generating report...")
        report = self._generate_report(
            file_info,
            exec_result,
            all_events,
            process_summary,
            file_summary,
            network_summary,
            persistence_summary,
            config_summary,
        )
        
        # Analyze risk indicators
        report["risk_indicators"] = self._analyze_risk_indicators(report)
        
        # Detect suspicious behaviors
        logger.info("🔍 Analyzing suspicious behaviors...")
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        behavior_log_path = LOGS_DIR / f"behavior_log_{self.scan_id[:8]}.txt"
        behavior_detector = SuspiciousBehaviorDetector(log_file=behavior_log_path)
        suspicious_behaviors = behavior_detector.check_behaviors(report)
        behavior_summary = behavior_detector.get_summary()
        
        # Generate simple threat assessment based on behaviors
        threat_assessment = self._generate_threat_assessment(suspicious_behaviors, behavior_summary)
        
        # Add behavior analysis to report
        report["suspicious_behaviors"] = {
            "total_detected": len(suspicious_behaviors),
            "behaviors": suspicious_behaviors,
            "summary": behavior_summary
        }
        report["threat_assessment"] = threat_assessment
        report["generated_at"] = datetime.now().isoformat()
        
        # Save report
        report_path = self._save_report(report)
        logger.info(f"💾 Report saved: {report_path}")
        logger.info(f"📋 Behavior log saved: {behavior_log_path}")
        
        # Print summary
        self._print_summary(report, behavior_summary)
        
        logger.info("\n" + "="*70)
        logger.info("✅ SANDBOX OBSERVATION COMPLETED")
        logger.info("="*70)
        
        # Display clickable HTML report link
        if hasattr(self, 'html_report_path') and self.html_report_path:
            print("\n" + "🌐 " + "="*68)
            print("📄 VIEW HTML REPORT:")
            print(f"   file://{self.html_report_path.absolute()}")
            print("="*70 + "\n")
        
        return report
    
    def _generate_threat_assessment(
        self, 
        suspicious_behaviors: List[Dict[str, Any]],
        behavior_summary: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Generate simple threat assessment based on detected behaviors"""
        
        if not suspicious_behaviors:
            return {
                "threat_level": "Safe",
                "risk_score": 0,
                "confidence": 95,
                "malware_type": "Benign",
                "by_category": {},
                "description": "No malicious behavior detected during sandbox execution",
                "impact": "This file appears safe based on observed behavior",
                "recommendations": [
                    "✅ File appears safe to use",
                    "💡 Always verify files from trusted sources",
                    "🔄 Keep antivirus definitions updated"
                ]
            }
        
        # Calculate threat level based on severity
        severity_weights = {"critical": 10, "high": 5, "medium": 2, "low": 1}
        risk_score = sum(severity_weights.get(b["severity"], 0) for b in suspicious_behaviors)
        risk_score = min(100, risk_score * 2)  # Scale to 0-100
        
        critical_count = behavior_summary["by_severity"].get("critical", 0)
        high_count = behavior_summary["by_severity"].get("high", 0)
        category_counts = behavior_summary["by_category"]
        unique_categories = len([c for c, count in category_counts.items() if count > 0])
        
        # Determine threat level
        if critical_count >= 2 or risk_score >= 80:
            threat_level = "Critical"
        elif critical_count >= 1 or high_count >= 3 or risk_score >= 50:
            threat_level = "High"
        elif high_count >= 1 or risk_score >= 30:
            threat_level = "Medium"
        else:
            threat_level = "Low"

        # Calculate Dynamic Confidence
        # Base confidence starts at 60% for any detected threat
        confidence = 60.0
        
        # 1. Category weighting (+8% per unique category detected)
        confidence += (unique_categories * 8.0)
        
        # 2. Severity weighting (+10% if predominant severity is high/critical)
        severity_ratio = (critical_count + high_count) / len(suspicious_behaviors)
        confidence += (severity_ratio * 15.0)
        
        # 3. Risk score weighting
        confidence += (risk_score / 10.0)
        
        # Cap at 99% (never 100% in security analysis)
        confidence = min(99.0, round(confidence, 1))
        
        # Determine malware type based on behavior categories
        category_counts = behavior_summary["by_category"]
        malware_type = "Unknown Malware"
        impact = "Potentially malicious activity detected"
        
        # Classify based on dominant behavior category
        if category_counts.get("file", 0) >= 2:
            malware_type = "Ransomware"
            impact = "This file exhibits ransomware-like behavior including rapid file modifications and potential encryption activities"
        elif category_counts.get("network", 0) >= 2:
            if any(b["key"] == "c2_communication" for b in suspicious_behaviors):
                malware_type = "Trojan/Backdoor"
                impact = "This file attempts to establish command & control communication with external servers"
            else:
                malware_type = "Downloader/Spyware"
                impact = "This file establishes network connections and may download additional malware or exfiltrate data"
        elif category_counts.get("process", 0) >= 2:
            malware_type = "Trojan"
            impact = "This file exhibits trojan-like behavior including process manipulation and potential code injection"
        elif category_counts.get("persistence", 0) >= 1:
            malware_type = "Persistent Malware"
            impact = "This file attempts to establish persistence mechanisms to survive system reboots"
        elif category_counts.get("anti_analysis", 0) >= 1:
            malware_type = "Evasive Malware"
            impact = "This file attempts to detect and evade analysis tools and sandboxes"
        
        # Generate recommendations based on threat level
        if threat_level in ["Critical", "High"]:
            recommendations = [
                "🚨 DO NOT execute this file on production systems",
                "🗑️ Delete the file immediately",
                "🛡️ Run a full system scan with updated antivirus",
                "🔐 Change passwords if the file was already executed",
                "📞 Report to security team if in corporate environment"
            ]
        elif threat_level == "Medium":
            recommendations = [
                "⚠️ Exercise extreme caution with this file",
                "🔍 Investigate the file source thoroughly",
                "🛡️ Run additional security scans",
                "🚫 Do not execute without proper authorization"
            ]
        else:
            recommendations = [
                "⚠️ Some suspicious activity detected",
                "🔍 Verify the file source",
                "🛡️ Consider running additional scans",
                "💡 Proceed with caution"
            ]
        
        # Get top 3 detected behaviors for description
        top_behaviors = sorted(
            suspicious_behaviors, 
            key=lambda b: severity_weights.get(b["severity"], 0),
            reverse=True
        )[:3]
        
        behavior_descriptions = [f"• {b['name']}" for b in top_behaviors]
        description = f"Detected {len(suspicious_behaviors)} suspicious behaviors:\n" + "\n".join(behavior_descriptions)
        
        return {
            "threat_level": threat_level,
            "risk_score": risk_score,
            "confidence": confidence,
            "malware_type": malware_type,
            "by_category": category_counts,
            "description": description,
            "impact": impact,
            "recommendations": recommendations if threat_level != "Safe" else [
                "✅ File appears safe to use",
                "💡 Always verify files from trusted sources"
            ],
            "detected_behaviors": len(suspicious_behaviors),
            "by_severity": behavior_summary["by_severity"],
            "by_category": behavior_summary["by_category"]
        }

    
    def _get_file_info(self, file_path: Path) -> Dict[str, Any]:
        """Get file metadata"""
        file_hash = hashlib.sha256(file_path.read_bytes()).hexdigest()
        
        return {
            "path": str(file_path),
            "name": file_path.name,
            "size": file_path.stat().st_size,
            "hash": file_hash,
            "type": file_path.suffix,
        }
    
    def _generate_report(
        self, 
        file_info: Dict[str, Any], 
        exec_result: Dict[str, Any],
        all_events: List[Dict[str, Any]],
        process_summary: Dict[str, Any],
        file_summary: Dict[str, Any],
        network_summary: Dict[str, Any],
        persistence_summary: Dict[str, Any] = None,
        config_summary: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        """Generate comprehensive observation report"""
        
        persistence_summary = persistence_summary or {}
        config_summary = config_summary or {}
        
        # Build complete report
        report = {
            "scan_id": self.scan_id,
            "file_info": file_info,
            "execution_info": {
                "start_time": exec_result["start_time"],
                "end_time": exec_result["end_time"],
                "duration": exec_result["duration"],
                "timeout": self.timeout,
                "exit_code": exec_result.get("exit_code"),
                "pid": exec_result["pid"],
                "terminated_forcefully": exec_result["terminated_forcefully"],
            },
            "events": all_events,
            "summary": {
                "total_events": len(all_events),
                "processes_created": process_summary["processes_created"],
                "files_modified": file_summary["total_file_events"],
                "network_connections": network_summary["total_connections"],
                "dns_queries": network_summary.get("dns_queries", 0),
                "persistence_attempts": persistence_summary.get("total_persistence_attempts", 0),
                "config_changes": config_summary.get("total_config_changes", 0),
                "file_write_burst": file_summary["file_write_burst_detected"],
            },
            "risk_indicators": [],
            "detailed_summaries": {
                "process": process_summary,
                "file": file_summary,
                "network": network_summary,
                "persistence": persistence_summary,
                "config": config_summary,
            }
        }
        
        return report
    
    def _generate_error_report(self, file_info: Dict[str, Any], exec_result: Dict[str, Any]) -> Dict[str, Any]:
        """Generate error report when execution fails"""
        return {
            "scan_id": self.scan_id,
            "file_info": file_info,
            "execution_info": {
                "success": False,
                "error": exec_result.get("error"),
                "start_time": exec_result.get("start_time"),
                "end_time": exec_result.get("end_time"),
            },
            "events": [],
            "summary": {
                "total_events": 0,
                "processes_created": 0,
                "files_modified": 0,
                "network_connections": 0,
                "persistence_attempts": 0,
                "file_write_burst": False,
            },
            "risk_indicators": [],
        }
    
    def _analyze_risk_indicators(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze behaviors and identify risk indicators"""
        
        indicators = []
        process_summary = report["detailed_summaries"]["process"]
        file_summary = report["detailed_summaries"]["file"]
        network_summary = report["detailed_summaries"]["network"]
        persistence_summary = report["detailed_summaries"].get("persistence", {})
        config_summary = report["detailed_summaries"].get("config", {})
        
        # Check process creation
        if process_summary["processes_created"] > RISK_THRESHOLDS["processes_created"]:
            indicators.append({
                "indicator": "Excessive Process Creation",
                "severity": "high",
                "description": f"Created {process_summary['processes_created']} child processes (threshold: {RISK_THRESHOLDS['processes_created']})",
                "evidence": [e["event_id"] for e in report["events"] if e["event_type"] == "process_created"][:5]
            })
        
        # Check network activity
        if network_summary["total_connections"] >= RISK_THRESHOLDS["network_connections"]:
            indicators.append({
                "indicator": "Network Communication",
                "severity": "critical",
                "description": f"Established {network_summary['total_connections']} network connections to {network_summary['unique_remote_ips']} unique IPs",
                "evidence": [e["event_id"] for e in report["events"] if e["event_type"].startswith("network_")][:5]
            })
        
        # Check DNS queries
        if network_summary.get("dns_queries", 0) > 0:
            indicators.append({
                "indicator": "DNS Queries Detected",
                "severity": "high",
                "description": f"Process made {network_summary['dns_queries']} DNS lookup(s) during execution — possible C2 beaconing or domain generation",
                "evidence": [e["event_id"] for e in report["events"] if e["event_type"] in ["dns_query", "dns_reverse_lookup"]][:5]
            })
        
        # Check file modifications
        if file_summary["total_file_events"] > RISK_THRESHOLDS["files_modified"]:
            indicators.append({
                "indicator": "Excessive File Modifications",
                "severity": "high",
                "description": f"Modified {file_summary['total_file_events']} files (threshold: {RISK_THRESHOLDS['files_modified']})",
                "evidence": [e["event_id"] for e in report["events"] if e["event_type"] == "file_modified"][:5]
            })
        
        # Check file write burst (ransomware indicator)
        if file_summary["file_write_burst_detected"]:
            indicators.append({
                "indicator": "File Write Burst Detected",
                "severity": "critical",
                "description": "Rapid file modifications detected — hallmark behavior of ransomware encryption",
                "evidence": [e["event_id"] for e in report["events"] if e["event_type"] == "file_modified"][:10]
            })
        
        # Check persistence attempts
        if persistence_summary.get("total_persistence_attempts", 0) >= RISK_THRESHOLDS.get("persistence_attempts", 1):
            indicators.append({
                "indicator": "Persistence Mechanism Detected",
                "severity": "critical",
                "description": f"File wrote to {persistence_summary['total_persistence_attempts']} startup/autorun location(s) — malware is attempting to survive reboots",
                "evidence": [e["event_id"] for e in report["events"] if e["category"] == "persistence"][:5]
            })
        
        # Check configuration changes
        if config_summary.get("total_config_changes", 0) > 0:
            indicators.append({
                "indicator": "System Configuration Modified",
                "severity": "high",
                "description": f"File modified {config_summary['total_config_changes']} system configuration file(s) (.plist/.ini/.cfg/etc.)",
                "evidence": [e["event_id"] for e in report["events"] if e["category"] == "config"][:5]
            })
        
        return indicators
    
    def _cleanup_old_reports(self):
        """Delete all old reports and logs to keep only the latest"""
        try:
            # Clean reports directory
            if REPORTS_DIR.exists():
                for file in REPORTS_DIR.glob("*"):
                    if file.is_file():
                        file.unlink()
                        logger.info(f"🗑️  Deleted old report: {file.name}")
            
            # Clean logs directory
            if LOGS_DIR.exists():
                for file in LOGS_DIR.glob("behavior_log_*.txt"):
                    if file.is_file():
                        file.unlink()
                        logger.info(f"🗑️  Deleted old log: {file.name}")
        except Exception as e:
            logger.warning(f"⚠️  Failed to clean old reports: {str(e)}")
    
    def _save_report(self, report: Dict[str, Any]) -> Path:
        """Save report to JSON file and generate HTML version"""
        # Clean old reports first
        logger.info("\n🧹 Cleaning old reports...")
        self._cleanup_old_reports()
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"sandbox_report_{timestamp}_{self.scan_id[:8]}"
        
        # Ensure REPORTS_DIR exists
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        # Save JSON report
        json_path = REPORTS_DIR / f"{filename}.json"
        with open(json_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Generate HTML report
        html_path = None
        try:
            html_generator = HTMLReportGenerator()
            html_path = REPORTS_DIR / f"{filename}.html"
            html_generator.generate(report, str(html_path))
            logger.info(f"📄 HTML report saved: {html_path}")
        except Exception as e:
            logger.error(f"❌ Failed to generate HTML report: {str(e)}")
        
        # Store HTML path for later display
        self.html_report_path = html_path
        
        return json_path
    
    def _print_summary(self, report: Dict[str, Any], behavior_summary: Dict[str, Any] = None):
        """Print human-readable summary"""
        summary = report.get("summary", {})
        risk_indicators = report.get("risk_indicators", [])
        
        print("\n" + "=" * 70)
        print("📊 OBSERVATION SUMMARY")
        print("=" * 70)
        print(f"Total Events: {summary.get('total_events', 0)}")
        print(f"Processes Created: {summary.get('processes_created', 0)}")
        print(f"Files Modified: {summary.get('files_modified', 0)}")
        print(f"Network Connections: {summary.get('network_connections', 0)}")
        print(f"File Write Burst: {'🚨 YES' if summary.get('file_write_burst') else '✅ NO'}")
        
        # Print suspicious behaviors
        if behavior_summary and behavior_summary.get('total_detected', 0) > 0:
            print(f"\n🔍 SUSPICIOUS BEHAVIORS: {behavior_summary['total_detected']} detected")
            by_severity = behavior_summary.get('by_severity', {})
            if by_severity.get('critical', 0) > 0:
                print(f"  🚨 Critical: {by_severity['critical']}")
            if by_severity.get('high', 0) > 0:
                print(f"  ⚠️  High: {by_severity['high']}")
            if by_severity.get('medium', 0) > 0:
                print(f"  ⚡ Medium: {by_severity['medium']}")
            if by_severity.get('low', 0) > 0:
                print(f"  ℹ️  Low: {by_severity['low']}")
        
        # Print threat assessment
        threat_assessment = report.get("threat_assessment", {})
        if threat_assessment:
            level = threat_assessment.get("threat_level", "Unknown")
            confidence = threat_assessment.get("confidence", 0)
            malware_type = threat_assessment.get("malware_type", "Unknown")
            print(f"\n🛡️  THREAT ASSESSMENT: {level} ({confidence}% confidence)")
            print(f"📋 Malware Type: {malware_type}")
        
        if risk_indicators:
            print(f"\n⚠️  {len(risk_indicators)} risk indicators detected:")
            for indicator in risk_indicators:
                severity_emoji = {
                    "low": "ℹ️",
                    "medium": "⚠️",
                    "high": "🔴",
                    "critical": "🚨"
                }.get(indicator["severity"], "❓")
                print(f"  {severity_emoji} [{indicator['severity'].upper()}] {indicator['indicator']}")
        else:
            print("\n✅ No significant risk indicators detected")


if __name__ == "__main__":
    # Test the observer
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python runtime_observer.py <file_path>")
        sys.exit(1)
    
    observer = RuntimeObserver(timeout=10)
    report = observer.observe(sys.argv[1])
