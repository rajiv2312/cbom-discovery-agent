"""Startup check: which external tools do the requested targets need, and
are they installed?

The network workers shell out to nmap / openssl / ssh-keyscan, and the remote
filesystem worker to ssh / scp. Without them a task does not crash the run, it
comes back as a failed finding, which is easy to miss in a CBOM that simply
has no network assets in it. This reports it up front instead.
"""
import shutil

# task type -> external commands it calls (see worker.py / workers_extra.py)
TOOLS_BY_TASK = {
    "discover": ["nmap"],
    "fingerprint_tls": ["openssl"],
    "fingerprint_starttls": ["openssl"],
    "fingerprint_ssh": ["nmap", "ssh-keyscan"],
    "scan_remote_filesystem": ["ssh", "scp"],
}
# a `discover` task fans out into TLS and SSH fingerprinting
FANOUT = {"discover": ["fingerprint_tls", "fingerprint_ssh"]}

CONSEQUENCE = {
    "nmap": "port discovery and SSH algorithm enumeration",
    "openssl": "TLS and STARTTLS fingerprinting",
    "ssh-keyscan": "SSH host-key collection",
    "ssh": "remote filesystem scans (sshfs: targets)",
    "scp": "remote filesystem scans (sshfs: targets)",
}


def required_tools(tasks):
    """Map tool name -> sorted task types that need it."""
    needed = {}
    seen = set()

    def add(task_type):
        if task_type in seen:
            return
        seen.add(task_type)
        for tool in TOOLS_BY_TASK.get(task_type, []):
            needed.setdefault(tool, set()).add(task_type)
        for child in FANOUT.get(task_type, []):
            add(child)

    for t in tasks:
        add(t.type)
    return {k: sorted(v) for k, v in needed.items()}


def missing_tools(tasks):
    """Tools the planned tasks need that are not on PATH."""
    return {tool: types for tool, types in required_tools(tasks).items()
            if shutil.which(tool) is None}


def report(tasks, stream):
    """Print a warning for each missing tool. Returns the missing mapping."""
    missing = missing_tools(tasks)
    for tool, types in sorted(missing.items()):
        print(f"WARNING: '{tool}' not found on PATH; {CONSEQUENCE.get(tool, tool)} "
              f"will fail or be skipped (needed by: {', '.join(types)}). See README, Requirements.",
              file=stream)
    if missing:
        print(file=stream)
    return missing
