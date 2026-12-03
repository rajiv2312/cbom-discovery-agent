"""Planner: decomposes targets into discovery/fingerprint tasks, and replans
once discovery results come back -- same shape as a planner/worker agentic
security architecture, scoped to crypto discovery (no exploitation tasks).

Targets come in seven shapes, dispatched by prefix:
  host[:port]            -> live network discovery/fingerprinting (default, no prefix)
  fs:<directory>         -> filesystem cert/key inventory
  code:<directory>       -> static application-code crypto scan
  vault:<url>            -> key-vault/KMS inventory (HashiCorp Vault HTTP API)
  tls:<host:port>        -> direct TLS fingerprint, skipping port discovery
  ssh:<host:port>        -> direct SSH fingerprint, skipping port discovery
  starttls:<proto>:host:port -> opportunistic-TLS fingerprint (smtp/imap/pop3/
                           ftp/ldap/xmpp); also catches the service speaking
                           plaintext with no STARTTLS offered at all, which is
                           itself a finding, not a silent miss
All but the first are leaf tasks: they don't fan out further, because
there's no "discover" step that precedes them the way port-scanning
precedes a network fingerprint -- the target already names exactly what to
scan. tls:/ssh: exist for the case recon already happened by some other
means (a CMDB, an inventory export, an operator who already knows a given
endpoint's role) and port-scanning it again would be redundant -- the same
shortcut a human analyst takes when they already know what they're looking
at.
"""
from tasks import Task

# Ports we treat as "worth a TLS handshake" when discovery doesn't already
# tell us the service name.
TLS_HINT_PORTS = {443, 8443, 9443, 465, 587, 636, 993, 995, 5061, 8080, 8883}
SSH_HINT_PORTS = {22}

LEAF_PREFIXES = {
    "fs": "scan_filesystem_certs",
    "code": "scan_code_crypto",
    "vault": "scan_vault",
    "tls": "fingerprint_tls",
    "ssh": "fingerprint_ssh",
    "starttls": "fingerprint_starttls",
    "manifests": "scan_dependency_manifests",
    "libs": "scan_installed_crypto_libs",
    "pcap": "scan_pcap",
    "sshfs": "scan_remote_filesystem",
}


class Planner:
    def __init__(self, targets):
        self.targets = targets

    def initial_tasks(self):
        """Step 1: one task per target -- a leaf scan for fs:/code:/vault:
        targets, or a `discover` task (network port scan) for a plain host.
        """
        tasks = []
        for t in self.targets:
            prefix, sep, rest = t.partition(":")
            if sep and prefix in LEAF_PREFIXES:
                tasks.append(Task(type=LEAF_PREFIXES[prefix], target=rest))
            else:
                tasks.append(Task(type="discover", target=t))
        return tasks

    def replan(self, finding):
        """Step 2: a discovery finding fans out into per-port fingerprint tasks."""
        if finding.task.type != "discover" or not finding.ok:
            return []
        host = finding.task.target
        new_tasks = []
        for port_info in finding.data.get("ports", []):
            port = port_info["port"]
            service = port_info.get("service", "")
            if port in SSH_HINT_PORTS or service.startswith("ssh"):
                new_tasks.append(Task(type="fingerprint_ssh", target=f"{host}:{port}",
                                       parent=finding.task.id))
            elif port in TLS_HINT_PORTS or "ssl" in service or "tls" in service or "https" in service:
                new_tasks.append(Task(type="fingerprint_tls", target=f"{host}:{port}",
                                       parent=finding.task.id))
        return new_tasks
