"""
SentinelAI Sandbox Runner
Container-aware execution wrapper.
Prevents Docker-in-Docker issues.
"""

import subprocess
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
    DOCKER_IMAGE_NAME
)

logging.basicConfig(
    level=logging.WARNING,
    format='%(message)s'
)

logger = logging.getLogger(__name__)


class SandboxRunner:

    def __init__(
        self,
        timeout: int = EXECUTION_TIMEOUT
    ):

        self.timeout = timeout

        self.process = None

        self.start_time = None

        self.end_time = None

        self.pid = None

        self.exit_code = None

        self.terminated_forcefully = False

        # Detect container
        self.inside_docker = Path(
            "/.dockerenv"
        ).exists()

    def execute(
        self,
        file_path: str
    ) -> Dict[str, Any]:

        file_path = Path(
            file_path
        ).resolve()

        if not file_path.exists():

            raise FileNotFoundError(
                f"File not found: {file_path}"
            )

        command = self._build_command(
            file_path
        )

        self.start_time = (
            datetime.now()
        )

        try:

            # Only use Docker if we're on host
            if (
                USE_DOCKER_ISOLATION
                and
                not self.inside_docker
            ):

                return self._execute_in_docker(
                    file_path
                )

            # Already inside container
            return self._execute_direct(
                command,
                file_path
            )

        except Exception as e:

            self.end_time = (
                datetime.now()
            )

            return {
                "success": False,
                "error": str(e),

                "pid": self.pid,

                "start_time": (
                    self.start_time.isoformat()
                    if self.start_time
                    else None
                ),

                "end_time": (
                    self.end_time.isoformat()
                    if self.end_time
                    else None
                )
            }

    def _execute_direct(
        self,
        command: List[str],
        file_path: Path
    ):

        logger.warning(
            "🔒 Running inside container"
        )

        self.process = (
            subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=file_path.parent
            )
        )

        self.pid = (
            self.process.pid
        )

        try:

            stdout, stderr = (
                self.process.communicate(
                    timeout=self.timeout
                )
            )

            self.exit_code = (
                self.process.returncode
            )

        except subprocess.TimeoutExpired:

            self._terminate_process()

            stdout = b""

            stderr = (
                b"Execution timed out"
            )

            self.exit_code = 124

        self.end_time = (
            datetime.now()
        )

        duration = (
            self.end_time -
            self.start_time
        ).total_seconds()

        return {
            "success": True,

            "pid": self.pid,

            "exit_code": self.exit_code,

            "start_time": (
                self.start_time.isoformat()
            ),

            "end_time": (
                self.end_time.isoformat()
            ),

            "duration": duration,

            "terminated_forcefully": (
                self.terminated_forcefully
            ),

            "stdout": (
                stdout.decode(
                    errors="ignore"
                )[:1000]
            ),

            "stderr": (
                stderr.decode(
                    errors="ignore"
                )[:1000]
            ),

            "command": " ".join(
                command
            ),

            "isolation": (
                "container"
            )
        }

    def _execute_in_docker(
        self,
        file_path: Path
    ):

        logger.warning(
            "🐳 Running with Docker isolation"
        )

        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            DOCKER_IMAGE_NAME,
            "python",
            "demo.py",
            str(file_path)
        ]

        self.process = (
            subprocess.Popen(
                docker_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
        )

        self.pid = (
            self.process.pid
        )

        try:

            stdout, stderr = (
                self.process.communicate(
                    timeout=self.timeout
                )
            )

            self.exit_code = (
                self.process.returncode
            )

        except subprocess.TimeoutExpired:

            self.process.kill()

            stdout = b""

            stderr = (
                b"Execution timed out"
            )

            self.exit_code = 124

        self.end_time = (
            datetime.now()
        )

        duration = (
            self.end_time -
            self.start_time
        ).total_seconds()

        return {
            "success": True,

            "pid": self.pid,

            "exit_code": self.exit_code,

            "start_time": (
                self.start_time.isoformat()
            ),

            "end_time": (
                self.end_time.isoformat()
            ),

            "duration": duration,

            "terminated_forcefully": (
                self.exit_code == 124
            ),

            "stdout": (
                stdout.decode(
                    errors="ignore"
                )[:1000]
            ),

            "stderr": (
                stderr.decode(
                    errors="ignore"
                )[:1000]
            ),

            "command": " ".join(
                docker_cmd
            ),

            "isolation": (
                "docker"
            )
        }

    def _build_command(
        self,
        file_path: Path
    ):

        extension = (
            file_path.suffix.lower()
        )

        if (
            extension
            not in
            FILE_TYPE_HANDLERS
        ):

            raise ValueError(
                f"Unsupported file type: {extension}"
            )

        handler = (
            FILE_TYPE_HANDLERS[
                extension
            ]
        )

        if handler is None:

            if extension == ".exe":

                return [
                    "wine",
                    str(file_path)
                ]

            return [
                str(file_path)
            ]

        return (
            handler +
            [str(file_path)]
        )

    def _terminate_process(
        self
    ):

        if not self.process:

            return

        try:

            parent = (
                psutil.Process(
                    self.process.pid
                )
            )

            children = (
                parent.children(
                    recursive=True
                )
            )

            parent.kill()

            for child in children:

                try:

                    child.kill()

                except:

                    pass

            self.terminated_forcefully = True

        except:

            pass