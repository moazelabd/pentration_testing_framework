"""
Endpoint / Directory Discovery - ACTIVE.

Checks a merged, de-duplicated set of candidate paths against the target
over HTTP(S):

  - a small built-in list of commonly-exposed paths (admin panels, .git,
    config files, ...)
  - real historical paths pulled from this target's own wayback.txt
    (written by wayback_urls.py), if that tool has already been run -
    these are paths that genuinely existed on the target at some point,
    which a generic wordlist could never guess.

This DOES send requests directly to the target - authorized targets only.
"""
import os
import re
import time

import requests

from modules import auth_ctx

USER_AGENT = "recon-framework/1.0"

# Overall wall-clock cap for the probing loop below. Without this, a mostly
# unreachable/filtered target (every path timing out instead of answering
# fast) hits worst case = len(candidates) * per-request timeout(6s), which
# with the wayback-derived paths included can be ~128 * 6s = ~13 minutes on
# one click - same class of unbounded-worst-case bug fixed in katana_crawl.py.
# Stopping after this many seconds keeps results partial-but-useful instead
# of making the user wait out the full worst case.
MAX_TOTAL_SECONDS = 120

# Quick-check list, not a full brute-force wordlist - it's meant to flag
# commonly-exposed paths, not replace a dedicated tool like gobuster/ffuf
# with a large wordlist.
COMMON_PATHS = [
    "robots.txt", "sitemap.xml", ".well-known/security.txt",
    ".git/HEAD", ".git/config", ".env", ".env.local",
    "admin", "administrator", "login", "wp-admin", "wp-login.php",
    "api", "api/v1", "graphql", "swagger", "swagger-ui",
    "backup", "backups", "config", "config.php", "config.json",
    "uploads", "dashboard", "console", "server-status",
    "test", "staging", "phpinfo.php", "readme.md", "changelog.md",
]

# Cap on how many extra wayback-derived paths we probe, so a target with
# thousands of archived URLs doesn't turn one click into a 20-minute scan.
MAX_WAYBACK_PATHS = 100


def get_cached(target_path: str) -> dict:
    result_path = os.path.join(target_path, "endpoints.txt")
    ran = os.path.isfile(result_path)
    lines = []
    if ran:
        with open(result_path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip()]
    return {"endpoints": lines, "ran": ran}


def _paths_from_wayback(target_path: str, limit: int = MAX_WAYBACK_PATHS) -> list:
    wb_path = os.path.join(target_path, "wayback.txt")
    if not os.path.isfile(wb_path):
        return []

    paths = []
    seen = set()
    with open(wb_path, "r", encoding="utf-8") as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            match = re.match(r"^https?://[^/]+(/.*)?$", url)
            if not match:
                continue
            path = (match.group(1) or "/").lstrip("/")
            if path and path not in seen:
                seen.add(path)
                paths.append(path)
            if len(paths) >= limit:
                break
    return paths


def run(domain: str, target_path: str) -> dict:
    # Adds the target's login cookie / Authorization header (if set) - own domain only.
    session = auth_ctx.make_session(domain, target_path, USER_AGENT)

    working_base = None
    for scheme in ("https", "http"):
        base = f"{scheme}://{domain}"
        try:
            session.get(base, timeout=8, allow_redirects=True)
            working_base = base
            break
        except requests.exceptions.RequestException:
            continue

    if not working_base:
        return {
            "error": f"Could not reach '{domain}' over HTTPS or HTTP. "
                     f"Check the domain is correct and currently online.",
            "status": 502,
        }

    # Merge the static wordlist with real paths seen in the Wayback
    # Machine data (if that tool has been run for this target), tagging
    # each candidate with where it came from and de-duplicating.
    candidates = {}
    for path in COMMON_PATHS:
        candidates.setdefault(path, set()).add("wordlist")
    wayback_paths = _paths_from_wayback(target_path)
    for path in wayback_paths:
        candidates.setdefault(path, set()).add("wayback")

    found = []
    checked = 0
    deadline = time.monotonic() + MAX_TOTAL_SECONDS
    stopped_early = False
    for path, sources in candidates.items():
        if time.monotonic() >= deadline:
            stopped_early = True
            break
        url = f"{working_base}/{path}"
        try:
            r = session.get(url, timeout=6, allow_redirects=False)
            checked += 1
            if r.status_code in (200, 204, 301, 302, 401, 403):
                found.append(f"{r.status_code}  {url}  ({', '.join(sorted(sources))})")
        except requests.exceptions.RequestException:
            checked += 1
            continue

    with open(os.path.join(target_path, "endpoints.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(found))

    result = {
        "endpoints": found,
        "count": len(found),
        "base": working_base,
        "candidates_checked": checked,
        "from_wayback": len(wayback_paths),
    }
    if stopped_early:
        result["note"] = (f"Stopped after {MAX_TOTAL_SECONDS}s - checked {checked}/"
                           f"{len(candidates)} candidates (likely a slow/filtered target). "
                           "Run again to continue checking the rest.")
    return result
