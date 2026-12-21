#!/usr/bin/env python3
"""Minimal Trufflerr plugin example."""

import json
import sys

request = json.load(sys.stdin)
if request.get("action") == "hello":
    response = {
        "ok": True,
        "message": "Your plugin is running.",
        "items": [{"title": "Input", "detail": json.dumps(request.get("input", {}))}],
    }
else:
    response = {"ok": False, "message": "Unsupported action"}

json.dump(response, sys.stdout)
sys.stdout.write("\n")
