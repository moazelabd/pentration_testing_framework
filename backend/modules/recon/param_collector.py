"""
Parameter Collector - PASSIVE, zero network calls.

Consolidates every parameterized URL found across the pipeline so the
active-testing phase has one place to pull its worklist from:

  uro_urls.txt - cleaned URLs from the URL Cleaner module (falls back to
                 wayback.txt when uro hasn't been run yet)

Filtered to lines containing '?' (i.e. URLs that actually carry query
parameters - `?id=1`, `?page=2`, ...), deduplicated, and saved to
all_params.txt.

(subdomains.txt is read too, opportunistically, if present - but a bare
hostname never contains '?', so it never actually survives the filter
below and isn't required. Don't gate this on Subdomain Enumeration having
run; only Wayback / URL Cleaner output actually matters here.)

Ready for the next phase: feed all_params.txt into the XSS Prober or
future vuln_scan modules instead of re-merging the per-tool outputs
every time. Run Wayback (+ URL Cleaner) first.
"""
import os

OUTPUT_FILE = "all_params.txt"


def get_cached(target_path: str) -> dict:
    result_path = os.path.join(target_path, OUTPUT_FILE)
    ran = os.path.isfile(result_path)
    lines = []
    if ran:
        with open(result_path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip()]
    return {"urls": lines, "ran": ran}


def _read_lines(path: str) -> list:
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def run(domain: str, target_path: str) -> dict:
    subdomains_path = os.path.join(target_path, "subdomains.txt")

    # Parameterized URLs: uro's cleaned output first, falling back to
    # raw wayback.txt if uro hasn't been run yet.
    url_source = None
    source_label = None
    for filename, label in [
        ("uro_urls.txt", "uro_urls.txt"),
        ("wayback.txt", "wayback.txt"),
    ]:
        path = os.path.join(target_path, filename)
        if os.path.isfile(path):
            url_source = path
            source_label = label
            break

    if url_source is None:
        return {
            "error": "Input results missing for this target - run Wayback Machine "
                     "(or URL Cleaner) first. Checked for a cleaned URL file "
                     "(uro_urls.txt / wayback.txt).",
            "status": 400,
        }

    subdomains = _read_lines(subdomains_path)
    urls = _read_lines(url_source)

    combined = list(dict.fromkeys(subdomains + urls))  # order-preserving dedupe

    # Keep only URLs that actually carry parameters; subdomains without a
    # query string drop out here naturally.
    param_urls = sorted({line for line in combined if "?" in line})

    with open(os.path.join(target_path, OUTPUT_FILE), "w", encoding="utf-8") as f:
        f.write("\n".join(param_urls))

    return {
        "urls": param_urls,
        "count": len(param_urls),
        "combined": len(combined),
        "url_source": source_label,
        "note": "Ready for the active-testing phase (XSS Prober / vuln_scan).",
    }
