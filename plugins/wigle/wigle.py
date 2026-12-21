#!/usr/bin/env python3
"""Trufflerr WiGLE plugin. Uses only Python's standard library."""

import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API_URL = "https://api.wigle.net/api/v2/network/search"
BSSID_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
MAX_LOOKUPS = 5


def emit(ok, message, items=None):
    json.dump(
        {"ok": ok, "message": message, "items": items or []},
        sys.stdout,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    sys.stdout.write("\n")


def lookup(api_name, api_token, bssid):
    query = urllib.parse.urlencode({"netid": bssid, "first": 0})
    credentials = base64.b64encode(f"{api_name}:{api_token}".encode("utf-8")).decode("ascii")
    request = urllib.request.Request(
        f"{API_URL}?{query}",
        headers={"Authorization": f"Basic {credentials}", "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=12) as response:
        data = json.loads(response.read(1024 * 1024).decode("utf-8"))
    if not data.get("success"):
        raise RuntimeError(data.get("message") or "WiGLE rejected the lookup")
    results = data.get("results") or []
    return results[0] if results else None


def main():
    try:
        request = json.load(sys.stdin)
    except Exception:
        emit(False, "Invalid request JSON")
        return

    if request.get("action") != "lookup":
        emit(False, "Unsupported action")
        return

    api_name = os.environ.get("WIGLE_API_NAME", "").strip()
    api_token = os.environ.get("WIGLE_API_TOKEN", "").strip()
    if not api_name or not api_token:
        emit(False, "Configure WIGLE_API_NAME and WIGLE_API_TOKEN in plugins/wigle/.env")
        return

    access_points = (request.get("input") or {}).get("access_points") or []
    bssids = []
    seen = set()
    for access_point in access_points:
        bssid = str(access_point.get("bssid", "")).strip()
        normalized = bssid.lower()
        if BSSID_RE.fullmatch(bssid) and normalized not in seen:
            seen.add(normalized)
            bssids.append(bssid)
        if len(bssids) >= MAX_LOOKUPS:
            break

    if not bssids:
        emit(False, "No access points are available. Start the passive Wi-Fi monitor first.")
        return

    items = []
    errors = []
    for index, bssid in enumerate(bssids):
        if index:
            time.sleep(1.0)
        try:
            network = lookup(api_name, api_token, bssid)
            if not network:
                items.append({"title": bssid, "detail": "No WiGLE match"})
                continue
            latitude = network.get("trilat")
            longitude = network.get("trilong")
            try:
                latitude = float(latitude)
                longitude = float(longitude)
                has_coordinates = -90 <= latitude <= 90 and -180 <= longitude <= 180
            except (TypeError, ValueError):
                has_coordinates = False
            if not has_coordinates:
                detail = "Match found; no valid coordinates in the record"
                item = {"title": network.get("ssid") or bssid, "detail": f"{bssid} · {detail}"}
            else:
                item = {
                    "title": network.get("ssid") or bssid,
                    "detail": f"{bssid} · {latitude:.5f}, {longitude:.5f} · {network.get('encryption') or 'security n/a'}",
                    "latitude": latitude,
                    "longitude": longitude,
                }
            items.append(item)
        except urllib.error.HTTPError as error:
            if error.code == 401:
                emit(False, "WiGLE authentication failed. Check the API Name and API Token.", items)
                return
            if error.code == 429:
                emit(False, "WiGLE rate limit reached. Try again later.", items)
                return
            errors.append(f"{bssid}: HTTP {error.code}")
        except Exception as error:
            errors.append(f"{bssid}: {type(error).__name__}")

    message = f"Checked {len(bssids)} BSSID(s). Coordinates are community-submitted and may be outdated or approximate."
    if errors:
        message += " Some lookups failed: " + "; ".join(errors[:3])
    emit(True, message, items)


if __name__ == "__main__":
    main()
