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
    SAFE_MODE,
    USE_DOCKER_ISOLATION,
    DOCKER_IMAGE_NAME,
    DOCKER_SANDBOX_USER,
    DOCKER_TIMEOUT_GRACE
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
            
            if USE_DOCKER_ISOLATION:
                exec_result = self._execute_in_docker(file_path, command)
                self.end_time = datetime.now()
                return exec_result
            
            # Direct execution fallback (Current behavior)
            return self._execute_direct(command, file_path)
            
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

    def _execute_direct(self, command: List[str], file_path: Path) -> Dict[str, Any]:
        """Original direct execution logic using subprocess"""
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
            "stdout": stdout.decode('utf-8', errors='ignore')[:1000],
            "stderr": stderr.decode('utf-8', errors='ignore')[:1000],
            "command": ' '.join(command),
            "isolation": "host"
        }

    def _execute_in_docker(self, file_path: Path, command: List[str]) -> Dict[str, Any]:
        """Execute file inside a Docker container for isolation"""
        logger.info(f"🐳 Starting DOCKER isolation: {file_path.name}")
        

        # Adjust command for container path (we'll mount to /samples so we don't overwrite /home/Admin)
        internal_file_path = file_path.name
        samples_host_path = file_path.parent.resolve()
        
        # Clean up strace log from previous run
        strace_log_path = samples_host_path / ".sentinel_strace.log"
        if strace_log_path.exists():
            strace_log_path.unlink()
        
        # Build the wine execution command (payload is in /samples)
        malware_cmd = f"{' '.join(command)} /samples/{internal_file_path}"
        
        # Use strace to trace real syscalls from inside the container
        # -f = follow child processes, -e = filter relevant syscalls, -o = write to shared volume
        container_script = (
            f"strace -f "
            f"-e trace=openat,write,connect,clone,execve,unlinkat,rename "
            f"-o /samples/.sentinel_strace.log "
            f"timeout {self.timeout} {malware_cmd} "
            f">/dev/null 2>&1 || true"
        )
        
        docker_cmd = [
            "docker", "run",  # NOTE: --rm removed so container stays in Docker Desktop for log inspection
            "--name", f"sentinel-analysis-{int(time.time())}",
            "--hostname", "DESKTOP-R7A2K",   # Stealth hostname
            "--network", "none",              # Total network isolation
            "--memory", "2g",
            "--cpus", "2",
            "--volume", f"{samples_host_path}:/samples:rw",
            DOCKER_IMAGE_NAME,
            "/bin/bash", "-c", container_script
        ]

        logger.info(f"📝 Stealth Docker command: {' '.join(docker_cmd)}")
        
        try:
            # Start docker process
            self.process = subprocess.Popen(
                docker_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
                bufsize=0
            )
            
            # Immediately check if it died
            time.sleep(0.2)
            if self.process.poll() is not None:
                _, stderr = self.process.communicate()
                raise Exception(f"Docker failed to start: {stderr.decode().strip()}")
            
            self.pid = self.process.pid
            
            try:
                stdout, stderr = self.process.communicate(timeout=self.timeout + DOCKER_TIMEOUT_GRACE)
                self.exit_code = self.process.returncode
            except subprocess.TimeoutExpired:
                logger.warning(f"⏰ Docker Timeout reached ({self.timeout}s), killing container...")
                self.process.kill()
                container_name = docker_cmd[3]
                subprocess.run(["docker", "kill", container_name], capture_output=True)
                stdout, stderr = b"", b"Execution timed out"
                self.exit_code = 124
            
            duration = (datetime.now() - self.start_time).total_seconds()
            
            return {
                "success": True,
                "pid": self.pid,
                "exit_code": self.exit_code,
                "start_time": self.start_time.isoformat(),
                "end_time": datetime.now().isoformat(),
                "duration": duration,
                "timeout": self.timeout,
                "terminated_forcefully": self.exit_code == 124,
                "stdout": stdout.decode('utf-8', errors='ignore')[:2000],
                "stderr": stderr.decode('utf-8', errors='ignore')[:2000],
                "command": ' '.join(docker_cmd),
                "isolation": "docker",
                "strace_log_path": str(strace_log_path),  # Path to strace log for parsing
            }
        except Exception as e:
            raise Exception(f"Docker execution error: {str(e)}")
    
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
