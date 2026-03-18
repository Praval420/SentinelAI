"""
SentinelAI Network Monitor
Tracks network connections established by monitored processes
"""

import psutil
import time
import socket
from datetime import datetime
from typing import List, Dict, Any, Set, Tuple
import logging
import uuid

from .config import NETWORK_POLL_INTERVAL, SEVERITY_RULES

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class NetworkMonitor:
    """Monitors network activity during sandbox execution"""
    
    def __init__(self, root_pid: int):
        """
        Initialize network monitor
        
        Args:
            root_pid: PID of the main process to monitor
        """
        self.root_pid = root_pid
        self.tracked_pids: Set[int] = {root_pid}
        self.events: List[Dict[str, Any]] = []
        self.known_connections: Set[Tuple[int, str, int, str, int]] = set()
        self.known_dns_ips: Set[str] = set()
        self.dns_queries: List[Dict[str, Any]] = []
        self.monitoring = False
        
    def add_pid(self, pid: int):
        """Add a PID to track"""
        self.tracked_pids.add(pid)
    
    def start_monitoring(self):
        """Start monitoring network activity"""
        self.monitoring = True
        
        # Get baseline connections (before execution)
        self._get_baseline_connections()
        
        logger.info(f"🌐 Network monitoring started for PID {self.root_pid}")
    
    def _get_baseline_connections(self):
        """Record existing connections as baseline"""
        try:
            all_connections = psutil.net_connections(kind='inet')
            for conn in all_connections:
                if conn.pid in self.tracked_pids:
                    conn_tuple = self._connection_to_tuple(conn)
                    if conn_tuple:
                        self.known_connections.add(conn_tuple)
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
    
    def poll(self):
        """Poll for new network connections and DNS queries"""
        if not self.monitoring:
            return
        
        try:
            all_connections = psutil.net_connections(kind='inet')
            
            for conn in all_connections:
                # Only track connections from our monitored processes
                if conn.pid not in self.tracked_pids:
                    continue
                
                conn_tuple = self._connection_to_tuple(conn)
                if not conn_tuple:
                    continue
                
                # Check if this is a new connection
                if conn_tuple not in self.known_connections:
                    self._record_connection(conn)
                    self.known_connections.add(conn_tuple)
                    
                    # DNS detection: UDP port 53 OR reverse-lookup new IPs
                    raddr = conn.raddr
                    if raddr:
                        remote_ip = raddr.ip
                        remote_port = raddr.port
                        if remote_port == 53 and remote_ip not in self.known_dns_ips:
                            self._record_dns_query(conn, remote_ip)
                            self.known_dns_ips.add(remote_ip)
                        elif remote_ip not in self.known_dns_ips:
                            # Attempt reverse lookup for any new IP
                            self._reverse_lookup(remote_ip)
                            self.known_dns_ips.add(remote_ip)
                    
        except (psutil.AccessDenied, psutil.NoSuchProcess) as e:
            logger.warning(f"⚠️  Network monitoring error: {str(e)}")
    
    def stop_monitoring(self):
        """Stop monitoring network activity"""
        self.monitoring = False
        logger.info(f"🛑 Network monitoring stopped. Captured {len(self.events)} connections")
    
    def _connection_to_tuple(self, conn) -> Tuple[int, str, int, str, int]:
        """Convert connection to hashable tuple"""
        try:
            if not conn.raddr:  # No remote address (listening socket)
                return None
            
            return (
                conn.pid,
                conn.laddr.ip if conn.laddr else "",
                conn.laddr.port if conn.laddr else 0,
                conn.raddr.ip if conn.raddr else "",
                conn.raddr.port if conn.raddr else 0,
            )
        except:
            return None
    
    def _record_connection(self, conn):
        """Record a network connection event"""
        try:
            # Get process name
            try:
                proc = psutil.Process(conn.pid)
                proc_name = proc.name()
            except:
                proc_name = "Unknown"
            
            # Determine connection type
            is_outbound = conn.status == 'ESTABLISHED' or conn.status == 'SYN_SENT'
            
            event = {
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.now().isoformat(),
                "event_type": "network_connection",
                "category": "network",
                "severity": SEVERITY_RULES["network_connection"],
                "details": {
                    "pid": conn.pid,
                    "process_name": proc_name,
                    "protocol": "TCP" if conn.type == 1 else "UDP",
                    "local_address": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                    "remote_address": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A",
                    "remote_ip": conn.raddr.ip if conn.raddr else "N/A",
                    "remote_port": conn.raddr.port if conn.raddr else 0,
                    "status": conn.status,
                    "direction": "outbound" if is_outbound else "inbound",
                }
            }
            
            self.events.append(event)
            
            logger.warning(
                f"🌐 Network connection: {proc_name} -> "
                f"{conn.raddr.ip}:{conn.raddr.port} ({conn.status})"
            )
            
        except Exception as e:
            logger.error(f"❌ Error recording connection: {str(e)}")

    def _record_dns_query(self, conn, remote_ip: str):
        """Record a DNS query event (UDP port 53)"""
        try:
            proc = psutil.Process(conn.pid)
            proc_name = proc.name()
        except:
            proc_name = "Unknown"

        entry = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(),
            "event_type": "dns_query",
            "category": "network",
            "severity": "high",
            "details": {
                "pid": conn.pid,
                "process_name": proc_name,
                "dns_server": remote_ip,
                "protocol": "UDP",
                "note": "Process sent UDP traffic to port 53 (DNS)"
            }
        }
        self.dns_queries.append(entry)
        self.events.append(entry)
        logger.warning(f"🔍 DNS query detected: {proc_name} -> DNS server {remote_ip}")

    def _reverse_lookup(self, ip: str):
        """Perform reverse DNS lookup and log the hostname"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            entry = {
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.now().isoformat(),
                "event_type": "dns_reverse_lookup",
                "category": "network",
                "severity": "medium",
                "details": {
                    "ip": ip,
                    "hostname": hostname,
                    "note": f"Resolved {ip} -> {hostname}"
                }
            }
            self.dns_queries.append(entry)
            self.events.append(entry)
            logger.info(f"🔎 Reverse DNS: {ip} -> {hostname}")
        except Exception:
            pass  # Not all IPs resolve; that's fine
    
    def get_events(self) -> List[Dict[str, Any]]:
        """Get all recorded events"""
        return self.events
    
    def get_summary(self) -> Dict[str, Any]:
        """Get monitoring summary"""
        events = self.events
        
        unique_remote_ips = set()
        unique_hostnames = set()
        for event in events:
            details = event["details"]
            remote = details.get("remote_address", "")
            if remote and remote != "N/A":
                ip = remote.split(":")[0]
                unique_remote_ips.add(ip)
            hostname = details.get("hostname")
            if hostname:
                unique_hostnames.add(hostname)
        
        return {
            "total_connections": len([e for e in events if e["event_type"] == "network_connection"]),
            "unique_remote_ips": len(unique_remote_ips),
            "remote_ips": list(unique_remote_ips),
            "unique_hostnames": list(unique_hostnames),
            "dns_queries": len(self.dns_queries),
            "outbound_connections": len([e for e in events if e.get("details", {}).get("direction") == "outbound"]),
            "inbound_connections": len([e for e in events if e.get("details", {}).get("direction") == "inbound"]),
        }


if __name__ == "__main__":
    # Test with current process
    import os
    
    monitor = NetworkMonitor(os.getpid())
    monitor.start_monitoring()
    
    print("Monitoring network for 5 seconds...")
    print("(Open a browser or make a network request to see events)")
    
    for _ in range(10):
        monitor.poll()
        time.sleep(0.5)
    
    monitor.stop_monitoring()
    
    print("\n" + "="*60)
    print("NETWORK MONITORING SUMMARY")
    print("="*60)
    summary = monitor.get_summary()
    for key, value in summary.items():
        print(f"{key}: {value}")
