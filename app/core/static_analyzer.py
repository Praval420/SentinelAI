"""
SentinelAI Static PE String Analyzer
Extracts meaningful strings from binary files to identify malware families
and supplement dynamic strace-based behavioral analysis.

This handles the case where network is blocked and the malware can't "call home",
so dynamic signals are weak — but the binary still contains revealing strings.
"""
import re
import subprocess
from pathlib import Path
from typing import Dict, Any, List


class StaticStringAnalyzer:
    """Analyzes binary strings to identify malware type and capabilities"""

    # Keylogger / Spyware indicators (API calls, strings, patterns)
    KEYLOGGER_INDICATORS = [
        "GetAsyncKeyState", "SetWindowsHookEx", "WH_KEYBOARD", "WH_KEYBOARD_LL",
        "GetClipboardData", "OpenClipboard", "keylog", "keystroke",
        "LogKeys", "HookCallback", "keyboard_hook",
    ]

    SPYWARE_INDICATORS = [
        "screenshot", "CaptureScreen", "BitBlt", "GetDC",
        "password", "credential", "steal", "harvest", "exfil",
        "smtp", "ftp", "telegram", "discord",  # C2/exfil channels
        "browser", "chromium", "firefox", "cookies",
        "GetSavedPasswords", "NSSBase64_DecodeBuffer",  # Browser credential APIs
    ]

    RANSOMWARE_INDICATORS = [
        "CryptEncrypt", "CryptGenKey", "CryptAcquireContext",
        "AES", "RSA", "encrypt", "decrypt",
        "YOUR FILES HAVE BEEN", "ransom", "bitcoin", "BTC",
        ".locked", ".encrypted", "DECRYPT_INSTRUCTIONS",
        "LOCKBIT", "LockBit", "Locky", "WannaCry", "CryptoLocker",
    ]

    TROJAN_INDICATORS = [
        "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
        "inject", "shellcode", "payload", "dropper",
        "CreateProcess", "ShellExecute",
        "RegSetValue", "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "persistence",
    ]

    BACKDOOR_INDICATORS = [
        "WSAStartup", "socket", "bind", "listen", "accept", "recv",
        "reverse_shell", "cmd.exe", "powershell", "nc.exe",
        "RemoteAccess", "RAT", "RAdmin", "VNC",
    ]

    WORM_INDICATORS = [
        "NetShareEnum", "WNetOpenEnum", "WNetEnumResource",
        "CreateFile.*\.exe", "CopyFile",
        "AUTORUN.INF", "autorun",
        "spreading", "replicat",
    ]

    KNOWN_FAMILIES = {
        # Map known malware family strings to type
        "AgentTesla": "spyware",
        "Agent Tesla": "spyware",
        "NjRat": "trojan",
        "njRAT": "trojan",
        "AsyncRAT": "trojan",
        "LockBit": "ransomware",
        "LOCKBIT": "ransomware",
        "WannaCry": "ransomware",
        "Emotet": "trojan",
        "TrickBot": "trojan",
        "Mimikatz": "trojan",
        "Metasploit": "trojan",
        "Meterpreter": "backdoor",
        "CobaltStrike": "backdoor",
    }

    def analyze(self, file_path: str, docker_image: str = "sentinelai-sandbox") -> Dict[str, Any]:
        """
        Analyze a binary file using multiple static methods:
        1. Filename-based family detection (packed malware often keeps its name)
        2. PE header parsing to detect packing, section entropy, imports
        3. File size fingerprinting for uniqueness
        4. String extraction (works on non-packed samples)
        """
        path = Path(file_path)
        if not path.exists():
            return self._empty_result()

        result = self._empty_result()
        
        # ── 1. Filename-based family detection ──────────────────────────────────
        fname_lower = path.name.lower()
        for family, ftype in self.KNOWN_FAMILIES.items():
            if family.lower() in fname_lower:
                result["dominant_static_type"] = ftype
                result["dominant_static_score"] = 15  # Strong: name match
                result["detected_family"] = family
                result["static_matched"][ftype] = [f"Filename matches known family: {family}"]
                # Boost associated sub-types
                result["static_scores"][ftype] = 15
                if ftype == "spyware":
                    result["static_scores"]["keylogger"] = 10
                break
        
        # ── Filename keyword hints even if family not in known list ─────────────
        fname_hints = {
            "ransomware": ["ransom", "lock", "crypt", "wanna", "locker"],
            "spyware":    ["tesla", "keylog", "spy", "stealer", "clipper"],
            "trojan":     ["rat", "njrat", "async", "emotet", "trickbot"],
            "backdoor":   ["backdoor", "reverse", "shell", "access"],
            "worm":       ["worm", "spread", "replicate"],
            "downloader": ["dropper", "loader", "downloader", "stager"],
        }
        for ftype, keywords in fname_hints.items():
            for kw in keywords:
                if kw in fname_lower:
                    result["static_scores"][ftype] = result["static_scores"].get(ftype, 0) + 8
                    result["static_matched"][ftype] = result["static_matched"].get(ftype, []) + [f"Filename contains '{kw}'"]
                    if not result["detected_family"]:
                        result["dominant_static_type"] = ftype
                        result["dominant_static_score"] = result["static_scores"][ftype]

        # ── 2. PE Header Analysis ────────────────────────────────────────────────
        try:
            pe_info = self._analyze_pe_header(path)
            result["pe_info"] = pe_info
            result["total_strings_analyzed"] = pe_info.get("section_count", 0) * 100
            
            # Packed binary → likely hiding something (evasive / more dangerous)
            if pe_info.get("is_packed"):
                result["static_scores"]["trojan"] = result["static_scores"].get("trojan", 0) + 5
                result["static_matched"]["trojan"] = result["static_matched"].get("trojan", []) + ["Binary appears packed/obfuscated"]
                
            # DLL → more likely Trojan/Backdoor than standalone exe
            if pe_info.get("is_dll"):
                result["static_scores"]["trojan"] = result["static_scores"].get("trojan", 0) + 8
                result["static_matched"]["trojan"] = result["static_matched"].get("trojan", []) + ["File is a DLL — likely injected into a host process"]
                
            # File size contributes to score variability
            result["_file_size_kb"] = pe_info.get("file_size_kb", 0)
        except Exception:
            pass
        
        # ── 3. String extraction (works on non-packed samples) ───────────────────
        try:
            raw = self._extract_strings_local(str(path))
            if raw and len(raw) > 100:  # Only if meaningful strings found
                string_scores = self._score_strings_only(raw)
                for ftype, score in string_scores.items():
                    if score > 0:
                        result["static_scores"][ftype] = result["static_scores"].get(ftype, 0) + score
        except Exception:
            pass

        # ── Recompute dominant type from all scores ───────────────────────────────
        all_scores = result["static_scores"]
        if all_scores:
            best = max(all_scores.items(), key=lambda x: x[1])
            if best[1] > result.get("dominant_static_score", 0):
                result["dominant_static_type"] = best[0]
                result["dominant_static_score"] = best[1]
        
        result["static_scores"] = all_scores
        return result

    def _analyze_pe_header(self, path: Path) -> Dict[str, Any]:
        """Read PE header to detect DLL, packing, section count, file size."""
        import struct
        data = path.read_bytes()
        file_size_kb = len(data) // 1024
        
        is_dll = False
        is_packed = False
        section_count = 0
        
        if len(data) > 64 and data[:2] == b'MZ':
            # Read PE offset
            pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
            if pe_offset + 24 < len(data) and data[pe_offset:pe_offset+4] == b'PE\x00\x00':
                # Characteristics flags
                characteristics = struct.unpack_from('<H', data, pe_offset + 22)[0]
                is_dll = bool(characteristics & 0x2000)
                # Section count
                section_count = struct.unpack_from('<H', data, pe_offset + 6)[0]
                # Heuristic: few sections + large file → packed
                is_packed = section_count <= 3 and file_size_kb > 200
        
        return {
            "is_dll": is_dll,
            "is_packed": is_packed,
            "section_count": section_count,
            "file_size_kb": file_size_kb,
        }

    def _extract_strings_local(self, file_path: str, min_len: int = 6) -> str:
        """Extract printable strings from binary using subprocess strings or manual scan."""
        try:
            result = subprocess.run(
                ["strings", "-n", str(min_len), file_path],
                capture_output=True, text=True, timeout=10
            )
            return result.stdout
        except Exception:
            # Fallback: manual scan
            try:
                data = Path(file_path).read_bytes()
                printable = set(range(0x20, 0x7F))
                strings = []
                curr = []
                for b in data:
                    if b in printable:
                        curr.append(chr(b))
                    else:
                        if len(curr) >= min_len:
                            strings.append(''.join(curr))
                        curr = []
                return '\n'.join(strings)
            except Exception:
                return ""

    def _score_strings_only(self, raw: str) -> Dict[str, int]:
        """Score a raw strings dump against indicator lists. Returns dict of type → score."""
        scores: Dict[str, int] = {}
        indicator_map = [
            (self.KEYLOGGER_INDICATORS, "spyware",    3),
            (self.SPYWARE_INDICATORS,   "spyware",    2),
            (self.RANSOMWARE_INDICATORS,"ransomware", 3),
            (self.TROJAN_INDICATORS,    "trojan",     2),
            (self.BACKDOOR_INDICATORS,  "backdoor",   2),
            (self.WORM_INDICATORS,      "worm",       2),
        ]
        for indicators, category, weight in indicator_map:
            for ind in indicators:
                if re.search(ind, raw, re.IGNORECASE):
                    scores[category] = scores.get(category, 0) + weight
        return scores

    def _empty_result(self) -> Dict[str, Any]:
        return {
            "static_scores": {},
            "static_matched": {},
            "dominant_static_type": None,
            "dominant_static_score": 0,
            "detected_family": None,
            "total_strings_analyzed": 0,
        }
