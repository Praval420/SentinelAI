"""
SentinelAI Strace Log Parser
Converts raw strace syscall output from inside Docker into behavioral signals
that the MalwareClassifier can score against.
"""
import re
from pathlib import Path
from typing import Dict, Any, List


class StraceParser:
    """Parses strace output to extract behavioral signals from malware execution"""

    # Paths that are Wine's own internals — not malware behavior
    WINE_NOISE_PATHS = [
        "/usr/lib/wine", "/usr/lib/i386-linux-gnu/wine", "/lib/ld-linux",
        "/lib/i386-linux-gnu", "/lib/aarch64-linux-gnu",
        "/usr/lib/locale", "/usr/share/locale", "/etc/ld.so", "/etc/nsswitch",
        "/proc/sys", "/etc/passwd", "/dev/null", "/etc/ssl", "/etc/hosts",
        "/home/Admin/.wine",  # Wine's own prefix
        "gconv-modules", "locale.nls", "l_intl.nls",
        "nls/", "wine/", "wineserver",
    ]

    # File extensions that suggest malicious intent
    SUSPICIOUS_EXTENSIONS = [
        ".exe", ".dll", ".bat", ".cmd", ".vbs", ".ps1", ".scr",
        ".doc", ".docx", ".xls", ".xlsx",  # Office docs (macro targets)
        ".pdf", ".txt", ".png", ".jpg",     # Ransomware targets
    ]

    def parse_log(self, log_path: str, duration: int = 60) -> Dict[str, Any]:
        """
        Parse a strace log file and return behavioral signals.
        
        Returns a dict with keys matching the MalwareClassifier summary format.
        """
        path = Path(log_path)
        if not path.exists():
            return self._empty_result()

        lines = path.read_text(errors="ignore").splitlines()

        files_opened: set = set()
        files_written: set = set()
        files_deleted: set = set()
        network_attempts: int = 0
        child_processes: int = 0
        execve_calls: List[str] = []
        persistence_paths: List[str] = []
        suspicious_file_writes: set = set()
        
        # New tracked indicators
        injection_attempts: int = 0
        anti_debug_attempts: int = 0
        privilege_escalations: int = 0

        fd_to_path: Dict[int, str] = {}

        for line in lines:
            # ── openat / open  ──────────────────────────────────────────────
            m = re.search(r'(?:open|openat)\([^,]*\s*"?([^"]+)"?.*=\s*(\d+)', line)
            if m:
                fpath, fd_str = m.group(1), m.group(2)
                fd = int(fd_str)
                if not self._is_wine_noise(fpath):
                    files_opened.add(fpath)
                    fd_to_path[fd] = fpath
                    if self._is_suspicious_target(fpath):
                        suspicious_file_writes.add(fpath)

            # ── close ────────────────────────────────────────────────────────
            m = re.search(r'close\((\d+)\)', line)
            if m:
                fd = int(m.group(1))
                fd_to_path.pop(fd, None)

            # ── write ────────────────────────────────────────────────────────
            if "write(" in line and "= " in line:
                m = re.search(r'write\((\d+),', line)
                if m:
                    fd = int(m.group(1))
                    if fd in fd_to_path:
                        files_written.add(fd_to_path[fd])
                        if self._is_suspicious_target(fd_to_path[fd]):
                            suspicious_file_writes.add(fd_to_path[fd])

            # ── unlink / unlinkat (file deletion) ────────────────────────────
            m = re.search(r'unlink(?:at)?\([^"]*"([^"]+)"', line)
            if m:
                fpath = m.group(1)
                if not self._is_wine_noise(fpath):
                    files_deleted.add(fpath)

            # ── connect (network) ─────────────────────────────────────────────
            if "connect(" in line and "AF_INET" in line:
                m = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', line)
                if m:
                    ip = m.group(1)
                    if not ip.startswith("127.") and ip != "0.0.0.0":
                        network_attempts += 1

            # ── clone / fork (process spawning) ──────────────────────────────
            if re.search(r'clone\(.*SIGCHLD\)', line) and "= " in line:
                ret = line.rsplit("=", 1)[-1].strip()
                try:
                    if int(ret) > 0:
                        child_processes += 1
                except ValueError:
                    pass

            # ── execve (new executables launched) ────────────────────────────
            m = re.search(r'execve\("([^"]+)"', line)
            if m:
                exe = m.group(1)
                if not self._is_wine_noise(exe):
                    execve_calls.append(exe)

            # ── mprotect / mmap (Potential Code Injection) ──────────────────
            # Look for PROT_EXEC changes on existing memory regions
            if "mprotect(" in line and "PROT_EXEC" in line:
                injection_attempts += 1
            
            # ── ptrace (Anti-Debugging) ─────────────────────────────────────
            if "ptrace(" in line:
                anti_debug_attempts += 1
                
            # ── setreuid / setuid (Privilege Escalation) ────────────────────
            if "setuid(" in line or "setreuid(" in line:
                privilege_escalations += 1

            # ── Persistence paths (registry-like or startup) ─────────────────
            persist_keywords = [
                "CurrentVersion/Run", "Startup", "autorun", "AppData/Roaming",
                "HKEY_", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
            ]
            for kw in persist_keywords:
                if kw.lower() in line.lower():
                    persistence_paths.append(line[:80])
                    break

        # Build summary
        file_write_burst = len(suspicious_file_writes) >= 5

        result = {
            "total_events": len(lines),
            "files_modified": len(files_written),
            "files_opened": len(files_opened),
            "files_deleted": len(files_deleted),
            "network_connections": network_attempts,
            "processes_created": max(0, child_processes - 2),  # Subtract Wine's own internal spawns
            "persistence_attempts": len(persistence_paths),
            "executable_creation": any(
                e for e in execve_calls
                if not self._is_wine_noise(e) and e not in ["/usr/lib/wine/wine", "/usr/bin/wine"]
            ),
            "file_write_burst": file_write_burst,
            "vm_detection": False,
            "debugger_detection": anti_debug_attempts > 0,
            
            # Advanced behavioral flags
            "process_injection": injection_attempts > 0,
            "privilege_escalation": privilege_escalations > 0,
            
            # Raw lists for display in report
            "_suspicious_files": list(suspicious_file_writes.union(files_written))[:20],
            "_network_ips": [],
            "_persistence_paths": persistence_paths[:10],
            "_execve_calls": [e for e in execve_calls if not self._is_wine_noise(e)][:10],
        }
        return result

    def _is_wine_noise(self, path: str) -> bool:
        path_lower = path.lower()
        return any(noise.lower() in path_lower for noise in self.WINE_NOISE_PATHS)

    def _is_suspicious_target(self, path: str) -> bool:
        """Returns True if this file access looks like a malware target"""
        path_lower = path.lower()
        # Documents, Desktop, Downloads — ransomware targets
        if any(d in path_lower for d in ["/documents/", "/desktop/", "/downloads/", "/home/admin/"]):
            return any(ext in path_lower for ext in self.SUSPICIOUS_EXTENSIONS)
        return False

    def _empty_result(self) -> Dict[str, Any]:
        return {
            "total_events": 0, "files_modified": 0, "files_opened": 0,
            "files_deleted": 0, "network_connections": 0, "processes_created": 0,
            "persistence_attempts": 0, "executable_creation": False,
            "file_write_burst": False, "vm_detection": False, "debugger_detection": False,
        }
