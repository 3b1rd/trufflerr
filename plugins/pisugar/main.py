"""Read-only PiSugar Power Manager client."""
import json
import math
import os
import re
import socket
import sys


def query(key):
    for family, address in ((socket.AF_UNIX, "/tmp/pisugar-server.sock"),
                            (socket.AF_INET, ("127.0.0.1", 8423))):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as conn:
                conn.settimeout(0.8)
                conn.connect(address)
                conn.sendall(f"get {key}\n".encode("ascii"))
                with conn.makefile("rb") as stream:
                    for _ in range(4):
                        line = stream.readline(256)
                        if not line or len(line) == 256:
                            break
                        name, sep, value = line.decode("ascii").strip().partition(":")
                        if sep and name == key and value.strip():
                            return value.strip()
        except (OSError, UnicodeError):
            continue
    raise OSError("PiSugar offline")


def model_label(raw):
    name = re.sub(r"[\s_-]", "", raw.lower()).removeprefix("pisugar")
    if name in ("2", "22leds", "24leds"):
        return "PiSugar 2"
    if name in ("2plus", "2+", "2pro"):
        return "PiSugar 2+"
    if name in ("3plus", "3+"):
        return "PiSugar 3+"
    if name == "3":
        # The official daemon uses one driver for the entire 3 family.
        variant = os.getenv("PISUGAR_3_VARIANT", "").strip()
        return "PiSugar " + variant if variant in ("3", "3+") else "3 / 3+"
    return "Unknown"


def read():
    try:
        level = float(query("battery"))
    except OSError:
        return {"ok": False, "message": "PiSugar offline"}
    except ValueError:
        level = math.nan
    if not 0 <= level <= 100:
        return {"ok": False, "message": "Invalid charge"}
    try:
        model = model_label(query("model"))
    except OSError:
        model = "Unknown"
    charge = f"{level:.1f}".removesuffix(".0") + "%"
    return {"ok": True, "message": charge, "items": [
        {"title": "Battery", "detail": charge},
        {"title": "Model", "detail": model},
    ]}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    print(json.dumps(read() if request.get("action") == "read" else
                     {"ok": False, "message": "Unknown action"}))
