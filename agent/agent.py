"""
MOJ endpoint agent entry point.

Monitoring is implemented in windows_endpoint_agent.py:
  - Watchdog file integrity (watched folders)
  - Background Defender monitor (WinDefend + real-time protection)
"""
from pathlib import Path

from windows_endpoint_agent import run


if __name__ == "__main__":
    run(Path(__file__).resolve().parent / "agent-config.json")

