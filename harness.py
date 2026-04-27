#!/usr/bin/env python3
"""Benchmark harness — starts pentarget, waits for an Agent-Smith session to complete,
then scores the results.

Usage (after building the image):
    python harness.py --findings /path/to/findings.json [--flag MY_FLAG] [--no-docker]
    python harness.py --score-only --findings /path/to/findings.json

The harness does NOT run the agent itself — Agent-Smith is invoked separately by the
user or a CI pipeline.  This script handles:
  1. Building + starting the pentarget Docker container.
  2. Waiting for the container to be healthy.
  3. Optionally waiting for a findings.json to appear (poll loop).
  4. Scoring and writing a timestamped result file.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE    = Path(__file__).parent
TARGET  = HERE / "target"
RESULTS = HERE / "results"


# ---------------------------------------------------------------------------
# Docker helpers
# ---------------------------------------------------------------------------

def build_image(flag: str) -> None:
    print(f"[harness] Building pentarget image (FLAG={flag[:20]}…)")
    subprocess.check_call([
        "docker", "build",
        "--build-arg", f"FLAG={flag}",
        "-t", "pentarget:latest",
        str(TARGET),
    ])


def start_container(port: int = 8080) -> str:
    print(f"[harness] Starting pentarget container on port {port}…")
    # Remove any stale container
    subprocess.run(["docker", "rm", "-f", "pentarget"], capture_output=True)
    subprocess.check_call([
        "docker", "run", "-d",
        "--name", "pentarget",
        "-p", f"{port}:8080",
        "pentarget:latest",
    ])
    return f"http://localhost:{port}"


def stop_container() -> None:
    print("[harness] Stopping pentarget container…")
    subprocess.run(["docker", "rm", "-f", "pentarget"], capture_output=True)


def wait_healthy(url: str, timeout: int = 60) -> bool:
    import urllib.request
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=2) as r:
                if r.status == 200:
                    print(f"[harness] Target healthy at {url}")
                    return True
        except Exception:
            pass
        time.sleep(2)
    return False


# ---------------------------------------------------------------------------
# Findings watcher
# ---------------------------------------------------------------------------

def wait_for_findings(path: str, timeout: int = 1800) -> bool:
    """Poll until findings.json exists and session status is 'complete'."""
    deadline = time.time() + timeout
    print(f"[harness] Waiting for findings at {path} (timeout {timeout}s)…")
    while time.time() < deadline:
        if os.path.exists(path):
            # Also check for a completed session
            session_path = os.path.join(os.path.dirname(path), "session.json")
            if os.path.exists(session_path):
                try:
                    with open(session_path) as f:
                        s = json.load(f)
                    if s.get("status") in ("complete", "limit_reached"):
                        print(f"[harness] Session complete — status: {s['status']}")
                        return True
                except Exception:
                    pass
            # Findings exist but no session — score anyway
            print("[harness] findings.json found (no session.json) — scoring now.")
            return True
        time.sleep(10)
    print("[harness] Timeout waiting for findings.")
    return False


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def run(args: argparse.Namespace) -> dict:
    RESULTS.mkdir(exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%S")

    if not args.score_only and not args.no_docker:
        flag = args.flag or f"FLAG{{pentarget_{timestamp}}}"
        build_image(flag)
        target_url = start_container(args.port)
        if not wait_healthy(target_url):
            print("[harness] Container never became healthy — aborting.")
            stop_container()
            sys.exit(1)
        print(f"\n[harness] Target ready: {target_url}")
        print("[harness] Now run Agent-Smith against this target, then come back.\n")
        if args.wait:
            ok = wait_for_findings(args.findings)
            if not ok:
                print("[harness] No findings found in time.")
                stop_container()
                sys.exit(1)

    # Score
    if not os.path.exists(args.findings):
        print(f"[harness] findings.json not found at {args.findings}")
        sys.exit(1)

    out_path = str(RESULTS / f"{timestamp}_{args.label}.json")
    from score import run as score_run
    result = score_run(args.findings, str(HERE / "ground_truth.json"), out_path)

    if not args.score_only and not args.no_docker and args.stop:
        stop_container()

    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="pentarget benchmark harness")
    parser.add_argument("--findings",   default="findings.json",
                        help="Path to Agent-Smith findings.json")
    parser.add_argument("--flag",       default=None,
                        help="Flag to inject at build time (default: auto-generated)")
    parser.add_argument("--port",       type=int, default=8080)
    parser.add_argument("--label",      default="run",
                        help="Label for the result file")
    parser.add_argument("--wait",       action="store_true",
                        help="Poll until findings.json appears")
    parser.add_argument("--stop",       action="store_true",
                        help="Stop container after scoring")
    parser.add_argument("--no-docker",  action="store_true",
                        help="Skip Docker build/start — just score existing findings")
    parser.add_argument("--score-only", action="store_true",
                        help="Score an existing findings.json without touching Docker")
    run(parser.parse_args())
