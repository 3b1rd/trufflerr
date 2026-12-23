#!/usr/bin/env python3
import json
import sys
from pathlib import Path


def read(path=Path("/proc/meminfo")):
    fields = {}
    for line in path.read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            fields[key] = int(value.split()[0])
    total = fields["MemTotal"]
    available = fields["MemAvailable"]
    swap = fields["SwapTotal"]
    used = swap - fields["SwapFree"]
    return {"ok": True, "message": "Memory", "items": [
        {"title": "RAM total", "detail": f"{total / 1024:.0f} MiB"},
        {"title": "Available", "detail": f"{available / 1024:.0f} MiB"},
        {"title": "RAM used", "detail": f"{100 * (total - available) / total:.1f}%"},
        {"title": "Swap used", "detail": f"{used / 1024:.0f} MiB" if swap else "Off"},
    ]}


if __name__ == "__main__":
    try:
        if json.load(sys.stdin).get("action") != "read":
            result = {"ok": False, "message": "Unknown action"}
        else:
            result = read()
    except (OSError, ValueError, LookupError, ArithmeticError, AttributeError):
        result = {"ok": False, "message": "Data unavailable"}
    print(json.dumps(result))
