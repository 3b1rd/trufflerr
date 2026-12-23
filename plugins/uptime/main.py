#!/usr/bin/env python3
import json
import sys
from pathlib import Path


def read(root=Path("/proc")):
    seconds = int(float((root / "uptime").read_text().split()[0]))
    days, remaining = divmod(seconds, 86400)
    hours, remaining = divmod(remaining, 3600)
    minutes, seconds = divmod(remaining, 60)
    load = (root / "loadavg").read_text().split()
    items = [{"title": "Uptime", "detail": f"{days}d {hours:02}:{minutes:02}:{seconds:02}"}]
    for index, interval in enumerate((1, 5, 15)):
        items.append({"title": f"Load {interval}m", "detail": load[index]})
    return {"ok": True, "message": "Since boot", "items": items}


if __name__ == "__main__":
    try:
        if json.load(sys.stdin).get("action") != "read":
            result = {"ok": False, "message": "Unknown action"}
        else:
            result = read()
    except (OSError, ValueError, LookupError, ArithmeticError, AttributeError):
        result = {"ok": False, "message": "Data unavailable"}
    print(json.dumps(result))
