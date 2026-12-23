#!/usr/bin/env python3
import json
import sys
from pathlib import Path


def read(root=Path("/sys/class/thermal")):
    items = []
    for zone in sorted(root.glob("thermal_zone*")):
        try:
            temp = int((zone / "temp").read_text()) / 1000
            name = (zone / "type").read_text().strip() or zone.name
        except (OSError, ValueError):
            continue
        items.append({"title": name[:15], "detail": f"{temp:.1f} C"})
        if len(items) == 8:
            break
    return {"ok": True, "message": "Temperature" if items else "No sensor", "items": items}


if __name__ == "__main__":
    try:
        if json.load(sys.stdin).get("action") != "read":
            result = {"ok": False, "message": "Unknown action"}
        else:
            result = read()
    except (OSError, ValueError, LookupError, ArithmeticError, AttributeError):
        result = {"ok": False, "message": "Data unavailable"}
    print(json.dumps(result))
