"""
SentinelAI Sandbox Runner
Controlled execution wrapper for suspicious files with timeout enforcement
"""

import os
import subprocess
import time
import signal
import psutil
from pathlib import Path
from typing import Optional, Dict, Any, List
from datetime import datetime
import logging

from .config import (
    EXECUTION_TIMEOUT,
    GRACEFUL_SHUTDOWN_TIMEOUT,
    FILE_TYPE_HANDLERS,
    SAFE_MODE
)

logging.basicConfig(level=logging.WARNING, format='%(message)s')
logger = logging.getLogger(__name__)


class SandboxRunner:
    """Executes files in a controlled sandbox environment with timeout enforcement"""
    
    def __init__(self, timeout: int = EXECUTION_TIMEOUT):
        """
        Initialize sandbox runner
        
        Args:
            timeout: Maximum execution time in seconds
        """
        self.timeout = timeout
        self.process: Optional[subprocess.Popen] = None
        self.start_time: Optional[datetime] = None
        self.end_time: Optional[datetime] = None
        self.pid: Optional[int] = None
        self.exit_code: Optional[int] = None
        self.terminated_forcefully = False
        
    def execute(self, file_path: str) -> Dict[str, Any]:
        """
        Execute a file in the sandbox
        
        Args:
            file_path: Path to the file to execute
            
        Returns:
            Dictionary containing execution metadata
        """
        file_path = Path(file_path).resolve()
        
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        if SAFE_MODE:
            logger.warning("⚠️  SAFE_MODE is enabled. Set config.SAFE_MODE=False for actual execution.")
        
        # Determine how to execute the file
        command = self._build_command(file_path)
        
        logger.info(f"🚀 Starting sandbox execution: {file_path.name}")
        logger.info(f"⏱️  Timeout: {self.timeout} seconds")
        logger.info(f"📝 Command: {' '.join(command)}")
        
        try:
            self.start_time = datetime.now()
            
            # Start the process
            self.process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
                cwd=file_path.parent if file_path.suffix != '.exe' else None,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0
            )
            
            self.pid = self.process.pid
            logger.info(f"✅ Process started with PID: {self.pid}")
            
            # Wait for timeout or completion
            try:
                stdout, stderr = self.process.communicate(timeout=self.timeout)
                self.exit_code = self.process.returncode
                self.end_time = datetime.now()
                
                logger.info(f"✅ Process completed naturally with exit code: {self.exit_code}")
                
            except subprocess.TimeoutExpired:
                logger.warning(f"⏰ Timeout reached ({self.timeout}s), terminating process...")
                self._terminate_process()
                self.end_time = datetime.now()
                
                # Get any output that was produced
                try:
                    stdout, stderr = self.process.communicate(timeout=1)
                except:
                    stdout, stderr = b"", b""
            
            duration = (self.end_time - self.start_time).total_seconds()
            
            return {
                "success": True,
                "pid": self.pid,
                "exit_code": self.exit_code,
                "start_time": self.start_time.isoformat(),
                "end_time": self.end_time.isoformat(),
                "duration": duration,
                "timeout": self.timeout,
                "terminated_forcefully": self.terminated_forcefully,
                "stdout": stdout.decode('utf-8', errors='ignore')[:1000],  # Limit output
                "stderr": stderr.decode('utf-8', errors='ignore')[:1000],
                "command": ' '.join(command)
            }
            
        except Exception as e:
            logger.error(f"❌ Execution failed: {str(e)}")
            self.end_time = datetime.now()
            
            return {
                "success": False,
                "error": str(e),
                "pid": self.pid,
                "start_time": self.start_time.isoformat() if self.start_time else None,
                "end_time": self.end_time.isoformat() if self.end_time else None,
            }
    
    def _build_command(self, file_path: Path) -> List[str]:
        """
        Build the execution command based on file type
        
        Args:
            file_path: Path to the file
            
        Returns:
            Command as list of strings
        """
        extension = file_path.suffix.lower()
        
        if extension not in FILE_TYPE_HANDLERS:
            raise ValueError(f"Unsupported file type: {extension}")
        
        handler = FILE_TYPE_HANDLERS[extension]
        
        if handler is None:
            # Direct execution (e.g., .exe)
            return [str(file_path)]
        else:
            # Requires interpreter
            return handler + [str(file_path)]
    
    def _terminate_process(self):
        """Terminate the running process (gracefully then forcefully)"""
        if not self.process:
            return
        
        try:
            # Get process and all children
            parent = psutil.Process(self.pid)
            children = parent.children(recursive=True)
            
            # Try graceful termination first
            logger.info("🛑 Attempting graceful termination...")
            parent.terminate()
            for child in children:
                try:
                    child.terminate()
                except psutil.NoSuchProcess:
                    pass
            
            # Wait for graceful shutdown
            try:
                parent.wait(timeout=GRACEFUL_SHUTDOWN_TIMEOUT)
                logger.info("✅ Process terminated gracefully")
                return
            except psutil.TimeoutExpired:
                pass
            
            # Force kill if still running
            logger.warning("⚠️  Graceful termination failed, forcing kill...")
            parent.kill()
            for child in children:
                try:
                    child.kill()
                except psutil.NoSuchProcess:
                    pass
            
            self.terminated_forcefully = True
            logger.info("✅ Process killed forcefully")
            
        except psutil.NoSuchProcess:
            logger.info("✅ Process already terminated")
        except Exception as e:
            logger.error(f"❌ Error during termination: {str(e)}")
    
    def get_process_tree(self) -> List[Dict[str, Any]]:
        """
        Get the process tree starting from the main process
        
        Returns:
            List of process information dictionaries
        """
        if not self.pid:
            return []
        
        try:
            parent = psutil.Process(self.pid)
            processes = [parent] + parent.children(recursive=True)
            
            tree = []
            for proc in processes:
                try:
                    tree.append({
                        "pid": proc.pid,
                        "name": proc.name(),
                        "cmdline": ' '.join(proc.cmdline()),
                        "status": proc.status(),
                        "parent_pid": proc.ppid(),
                        "create_time": datetime.fromtimestamp(proc.create_time()).isoformat(),
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            
            return tree
            
        except psutil.NoSuchProcess:
            return []


if __name__ == "__main__":
    # Simple test
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python sandbox_runner.py <file_path>")
        sys.exit(1)
    
    runner = SandboxRunner(timeout=10)
    result = runner.execute(sys.argv[1])
    
    print("\n" + "="*60)
    print("EXECUTION RESULT")
    print("="*60)
    for key, value in result.items():
        print(f"{key}: {value}")
