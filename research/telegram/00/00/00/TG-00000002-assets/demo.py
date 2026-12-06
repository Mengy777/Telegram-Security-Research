"""Offline teaching model. No Telegram code, codecs, media files, or networking.
Run: python -I -S -B demo.py
An isolated Python interpreter is NOT an OS security sandbox.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve()
BASE = {"kind": "teaching-animation", "width": 16, "height": 16, "frames": 2}
SCENARIOS = [
    {"name": "automatic_preview", "auto_download": True, "autoplay": True},
    {"name": "autoplay_off_preview_remains", "auto_download": True, "autoplay": False},
    {"name": "download_off_cold_cache", "auto_download": False, "autoplay": False},
    {"name": "download_off_warm_cache", "auto_download": False, "autoplay": False, "cached": True},
    {"name": "gate_before_parsing", "auto_download": True, "autoplay": True, "require_activation": True},
    {"name": "budget_rejected_before_decoder", "auto_download": True, "autoplay": True, "max_pixels": 128},
    {"name": "controlled_worker_exception", "auto_download": True, "autoplay": True, "simulate_fault": True},
]

def worker(case):
    events = ["message_received"]
    # No user activates any scenario. Cache/download are model booleans, not real IO.
    available = case.get("cached", False) or case["auto_download"]
    if not available:
        return {"events": events + ["waiting_for_bytes"], "decoder_calls": 0, "frames": 0}
    events.append("bytes_available")
    if case.get("require_activation", False):
        return {"events": events + ["waiting_for_activation"], "decoder_calls": 0, "frames": 0}
    # Only an ordinary short teaching descriptor; no binary format is parsed.
    header = json.loads(json.dumps(BASE))
    events.append("metadata_parsed")
    if header["width"] * header["height"] > case.get("max_pixels", 1024):
        return {"events": events + ["policy_rejected"], "decoder_calls": 0, "frames": 0}
    events.append("toy_decoder_called")
    if case.get("simulate_fault", False):
        raise RuntimeError("intentional teaching exception; not a media vulnerability")
    # Do not allocate image surfaces or perform resource-intensive operations.
    shown = header["frames"] if case["autoplay"] else 1
    return {"events": events + ["animation" if case["autoplay"] else "preview"],
            "decoder_calls": 1, "frames": shown}

def run():
    rows = []
    for case in SCENARIOS:
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(SCRIPT), "--worker"],
            input=json.dumps(case), capture_output=True, text=True, timeout=5,
            cwd=str(SCRIPT.parent),
        )
        if case.get("simulate_fault"):
            if result.returncode != 3:
                raise AssertionError("Controlled worker exception was not contained")
            output = {"events": ["worker_exited", "parent_continues"], "decoder_calls": None,
                      "frames": None, "worker_returncode": result.returncode}
        else:
            if result.returncode != 0:
                raise RuntimeError("Unexpected worker error: " + result.stderr[:200])
            output = json.loads(result.stdout)
        rows.append({"scenario": case["name"], "user_actions": 0, **output})
    by_name = {row["scenario"]: row for row in rows}
    checks = [
        by_name["automatic_preview"]["decoder_calls"] == 1,
        by_name["autoplay_off_preview_remains"]["decoder_calls"] == 1,
        by_name["autoplay_off_preview_remains"]["frames"] == 1,
        by_name["download_off_cold_cache"]["decoder_calls"] == 0,
        by_name["download_off_warm_cache"]["decoder_calls"] == 1,
        by_name["gate_before_parsing"]["events"][-1] == "waiting_for_activation",
        "metadata_parsed" not in by_name["gate_before_parsing"]["events"],
        by_name["budget_rejected_before_decoder"]["decoder_calls"] == 0,
        by_name["controlled_worker_exception"]["events"][-1] == "parent_continues",
    ]
    if not all(checks):
        raise AssertionError("A teaching invariant failed")
    print(json.dumps({
        "model": "generic-media-policy-v1", "python": sys.version.split()[0],
        "source_sha256": hashlib.sha256(SCRIPT.read_bytes()).hexdigest(),
        "scenarios": len(rows), "checks_passed": len(checks), "results": rows,
        "scope": "policy model only; not Telegram, not an exploit, not an OS sandbox",
    }, indent=2))

if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        try:
            print(json.dumps(worker(json.loads(sys.stdin.read(4096)))))
        except RuntimeError:
            print("controlled teaching exception", file=sys.stderr)
            sys.exit(3)
    elif not sys.argv[1:]:
        run()
    else:
        raise SystemExit("Run without arguments")
