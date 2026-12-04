"""
Shared registry of in-flight external-tool subprocesses, so a running tool
can be cancelled from a separate request while the original request is still
blocked waiting for it.

Why this exists: every tool that shells out to an external CLI (httpx,
katana, jsluice, wafw00f, subfinder, urldedupe) used to call
subprocess.run(..., timeout=N) directly. That call blocks the Flask request
thread until the process exits or the timeout fires - there was no way to
stop it early from the UI. run_cancelable() below does the same job but
keeps a handle to the live subprocess.Popen in a shared dict, keyed by
(target id, tool key), so a separate "cancel" request can call cancel()
and have it actually kill the right process.

Requires the Flask app to run with threaded=True (see app.py) - otherwise
the dev server can only handle one request at a time, and a cancel request
would never even be received while a tool is still running.
"""
import subprocess
import threading

_lock = threading.Lock()
_procs = {}  # (target_id, tool_key) -> subprocess.Popen


def run_cancelable(target_id: str, tool_key: str, args, timeout=None, input=None, text=True):
    """Drop-in replacement for subprocess.run(args, timeout=timeout, input=input,
    text=text, capture_output=True) that registers the Popen so cancel() can
    kill it. Returns a subprocess.CompletedProcess. Raises
    subprocess.TimeoutExpired on timeout, same as subprocess.run() - the
    caller's existing except block still works unchanged.

    Raises RuntimeError("cancelled") if cancel() killed it before it would
    have finished on its own - callers should catch this alongside
    TimeoutExpired and return a clear "cancelled by user" error."""
    key = (target_id, tool_key)
    proc = subprocess.Popen(
        args,
        stdin=subprocess.PIPE if input is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
    )
    with _lock:
        _procs[key] = proc
    try:
        out, err = proc.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    finally:
        with _lock:
            if _procs.get(key) is proc:
                del _procs[key]
    if getattr(proc, "_cancelled_by_user", False):
        raise RuntimeError("cancelled")
    return subprocess.CompletedProcess(args, proc.returncode, out, err)


def cancel(target_id: str, tool_key: str) -> bool:
    """Kill the in-flight process for (target_id, tool_key), if any. Returns
    True if something was actually running and got the kill signal."""
    with _lock:
        proc = _procs.get((target_id, tool_key))
    if proc is None or proc.poll() is not None:
        return False
    proc._cancelled_by_user = True
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    return True


def is_running(target_id: str, tool_key: str) -> bool:
    with _lock:
        proc = _procs.get((target_id, tool_key))
    return proc is not None and proc.poll() is None
