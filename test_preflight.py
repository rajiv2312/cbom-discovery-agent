#!/usr/bin/env python3
"""Checks the startup tool check (preflight.py): which external tools the
planned tasks need, and that missing ones are reported, not silent."""
import io
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import preflight                    # noqa: E402
from planner import Planner         # noqa: E402

checks = {}


def check(name, ok):
    checks[name] = bool(ok)


def tasks(*targets):
    return Planner(list(targets)).initial_tasks()


def main():
    # file/code scans need no external tools
    check("fs/code/vault/pcap targets need no tools",
          preflight.required_tools(tasks("fs:/etc", "code:/srv", "pcap:x.pcapng")) == {})
    # a plain host fans out into TLS + SSH fingerprinting
    need = preflight.required_tools(tasks("10.0.0.5"))
    check("host target needs nmap, openssl, ssh-keyscan",
          set(need) == {"nmap", "openssl", "ssh-keyscan"})
    check("sshfs: target needs ssh and scp only",
          set(preflight.required_tools(tasks("sshfs:u@h:22:/etc"))) == {"ssh", "scp"})
    check("starttls: target needs openssl only",
          set(preflight.required_tools(tasks("starttls:smtp:h:25"))) == {"openssl"})

    # everything installed -> no output
    with mock.patch("preflight.shutil.which", return_value="/usr/bin/x"):
        buf = io.StringIO()
        missing = preflight.report(tasks("10.0.0.5"), buf)
    check("no warning when all tools present", missing == {} and buf.getvalue() == "")

    # nothing installed -> one warning per needed tool, run not aborted
    with mock.patch("preflight.shutil.which", return_value=None):
        buf = io.StringIO()
        missing = preflight.report(tasks("10.0.0.5"), buf)
    out = buf.getvalue()
    check("warns for each missing tool", set(missing) == {"nmap", "openssl", "ssh-keyscan"}
          and all(f"'{t}' not found" in out for t in missing))
    check("file-only run stays quiet even with no tools",
          preflight.missing_tools(tasks("fs:/etc")) == {})

    print("preflight results")
    for name, ok in checks.items():
        print(f"  {'pass' if ok else 'FAIL'}  {name}")
    print(f"{sum(checks.values())}/{len(checks)} passed")
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()
