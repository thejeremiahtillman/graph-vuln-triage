import subprocess


def run_ping(host):
    # TP1: shell=True with an interpolated string, `host` arrives tainted from /ping
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def run_ping_safe(host):
    # D1 decoy: identical-looking sink, but the caller (safe_ping) validates
    # `host` against a strict allowlist regex before it ever gets here.
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def health_check():
    # D3 decoy: same dangerous-looking function, called with a hardcoded
    # literal from an internal cron path — no user input reaches it.
    return run_ping("8.8.8.8")
