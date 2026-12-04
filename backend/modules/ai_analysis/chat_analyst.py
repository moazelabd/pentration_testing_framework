"""
AI Chat Analyst - a conversational version of the AI Findings Analyst, backed
by a local Ollama model instead of a paid API (no key, no cost, nothing
leaves your machine).

Unlike ai_findings.run() (which sends EVERY saved result file in one shot),
this only pulls in the specific tool's result file(s) the person actually
asks about in their message - e.g. "analyze what subfinder found" only reads
subfinder/subdomains output, not the whole target. That keeps replies fast
and keeps the model from drowning in irrelevant context.

Requires Ollama running locally (`ollama serve`, usually automatic after
install) with a model pulled (`ollama pull llama3.1`). See README for setup.
"""
import os

import requests

OLLAMA_URL = "http://localhost:11434/v1/chat/completions"
DEFAULT_MODEL = "llama3.2:1b"
REQUEST_TIMEOUT = 120
MAX_CHARS_PER_FILE = 8000
MAX_HISTORY_MESSAGES = 12  # keep the last N turns so context doesn't grow forever

# Maps words the person might actually type (English or Arabic, tool name or
# plain description) to the result file(s) that tool writes. A message can
# match several entries - all matched files get pulled in together.
TOOL_FILE_MAP = {
    "subfinder": ["subfinder.txt", "subdomains.txt"],
    "subdomain": ["subdomains.txt", "subfinder.txt"],
    "سبفايندر": ["subfinder.txt", "subdomains.txt"],
    "سب فايندر": ["subfinder.txt", "subdomains.txt"],
    "سبدومين": ["subdomains.txt", "subfinder.txt"],
    "httpx": ["live_hosts.txt"],
    "live host": ["live_hosts.txt"],
    "هوست": ["live_hosts.txt"],
    "katana": ["katana_urls.txt"],
    "crawl": ["katana_urls.txt"],
    "waf": ["waf.txt"],
    "port": ["ports.txt"],
    "nmap": ["ports.txt", "nse_vuln.txt"],
    "بورت": ["ports.txt"],
    "dns": ["dns_records.txt"],
    "whois": ["whois.txt"],
    "tech": ["techinfo.txt"],
    "tls": ["tls_checks.txt", "techinfo.txt"],
    "ssl": ["tls_checks.txt"],
    "endpoint": ["endpoints.txt"],
    "wayback": ["wayback.txt"],
    "js file": ["js_files.txt"],
    "jsluice": ["jsluice_urls.txt", "jsluice_secrets.txt"],
    "secret": ["jsluice_secrets.txt"],
    "xss": ["xss_probe.txt"],
    "redirect": ["open_redirect_probe.txt"],
    "sqli": ["sqli_probe.txt"],
    "sql injection": ["sqli_probe.txt"],
    "lfi": ["lfi_probe.txt"],
    "misconfig": ["web_misconfig.txt"],
    "takeover": ["subdomain_takeover.txt"],
    "cve": ["cve_merged.txt", "cve_nvd.txt", "cve_circl.txt"],
}

ALL_RESULT_FILES = sorted({f for files in TOOL_FILE_MAP.values() for f in files})

SYSTEM_PROMPT = """You are a penetration-testing assistant built into a pentest \
framework's web UI. The person chatting with you is the one running the scans \
(an authorized tester), not an attacker targeting someone else.

When you're given saved tool-result text, base your answer on it - quote the \
relevant lines, and if something looks like a potential vulnerability, give \
your best-effort probability/confidence (e.g. "SQLi probability: ~70%") with \
a short reason, and suggest a concrete next test. Say plainly when the \
evidence is too thin to judge. Never claim certainty that isn't supported \
by the text you were given. If no relevant result file is attached for what \
they're asking about, say so and suggest which tool to run first - don't \
invent findings.

Always reply in English, even if the person's message is in Arabic or any \
other language."""


def _find_referenced_files(message: str) -> list:
    low = message.lower()
    found = []
    for keyword, files in TOOL_FILE_MAP.items():
        if keyword in low:
            for f in files:
                if f not in found:
                    found.append(f)
    return found


def _read_snippet(target_path: str, filename: str) -> str:
    path = os.path.join(target_path, filename)
    if not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read().strip()
    return content[:MAX_CHARS_PER_FILE]


def _available_files_index(target_path: str) -> str:
    """A short "here's what you have" listing (names + line counts only, no
    content) for when the message doesn't name a specific tool."""
    lines = []
    for name in ALL_RESULT_FILES:
        path = os.path.join(target_path, name)
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                count = sum(1 for line in f if line.strip())
            if count:
                lines.append(f"- {name} ({count} line(s))")
    if not lines:
        return "(no Recon/Vuln Scan tools have been run for this target yet)"
    return "\n".join(lines)


def chat(message: str, history: list, domain: str, target_path: str, model: str = DEFAULT_MODEL) -> dict:
    message = (message or "").strip()
    if not message:
        return {"error": "Empty message.", "status": 400}

    referenced = _find_referenced_files(message)
    if referenced:
        blocks = []
        for name in referenced:
            content = _read_snippet(target_path, name)
            if content:
                blocks.append(f"### {name}\n{content}")
        if blocks:
            context = (f"Target: {domain}\n\nRelevant saved result file(s) for this "
                       f"question:\n\n" + "\n\n".join(blocks))
        else:
            context = (f"Target: {domain}\n\nThe person asked about a tool, but its result "
                       f"file is empty or hasn't been run yet. Available result files right "
                       f"now:\n{_available_files_index(target_path)}")
    else:
        context = (f"Target: {domain}\n\nNo specific tool was named in this message. Result "
                   f"files currently available (ask the person to name one of these tools "
                   f"if they want a specific analysis):\n{_available_files_index(target_path)}")

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    for turn in (history or [])[-MAX_HISTORY_MESSAGES:]:
        role = turn.get("role")
        content = str(turn.get("content") or "")
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": f"{context}\n\n---\n\nQuestion: {message}"})

    try:
        resp = requests.post(
            OLLAMA_URL,
            json={"model": model, "messages": messages, "stream": False},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.exceptions.ConnectionError:
        return {
            "error": "Can't reach Ollama on localhost:11434 - is it running? Start it with "
                     "'ollama serve' (usually starts automatically after install), and make "
                     f"sure the model is pulled: 'ollama pull {model}'.",
            "status": 502,
        }
    except requests.exceptions.RequestException as e:
        return {"error": f"Request to Ollama failed: {e}", "status": 502}

    if resp.status_code == 404:
        return {
            "error": f"Ollama doesn't have the model '{model}' pulled yet - run: "
                     f"'ollama pull {model}'.",
            "status": 502,
        }
    if resp.status_code != 200:
        return {"error": f"Ollama returned an error ({resp.status_code}): {resp.text[:300]}",
                "status": 502}

    try:
        reply = resp.json()["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, ValueError) as e:
        return {"error": f"Unexpected response shape from Ollama: {e}", "status": 502}

    return {"reply": reply, "used_files": referenced}
