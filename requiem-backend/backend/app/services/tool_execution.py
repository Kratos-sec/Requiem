"""Bounded subprocess execution with cooperative scan cancellation."""

import subprocess
import time
import os


def run_tool(command, timeout, is_running=None):
    if is_running and not is_running():
        return {
            "status": "cancelled",
            "stdout": "",
            "stderr": "Scan cancelled.",
            "returncode": None,
        }
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except OSError as exc:
        return {
            "status": "unavailable",
            "stdout": "",
            "stderr": str(exc),
            "returncode": None,
        }
    deadline = time.monotonic() + timeout
    status = "completed"
    try:
        while True:
            if is_running and not is_running():
                status = "cancelled"
                break
            if time.monotonic() >= deadline:
                status = "timed_out"
                break
            try:
                stdout, stderr = process.communicate(
                    timeout=min(0.2, max(0.01, deadline - time.monotonic()))
                )
                return {
                    "status": "completed" if process.returncode == 0 else "failed",
                    "stdout": stdout,
                    "stderr": stderr,
                    "returncode": process.returncode,
                }
            except subprocess.TimeoutExpired:
                continue
        process.kill()
        stdout, stderr = process.communicate()
        return {
            "status": status,
            "stdout": stdout,
            "stderr": stderr,
            "returncode": process.returncode,
        }
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
