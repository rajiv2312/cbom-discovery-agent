"""Two integration shapes for plugging this into a larger agentic security
platform, per the earlier decision to design for both without knowing yet
which one a given deployment actually supports.

Neither is wired to a real instance -- these are the seams to fill in once
that's confirmed. The discovery logic in worker.py doesn't depend on
either; both adapters just move Task/Finding objects across a boundary.
"""
from tasks import Task, Finding


class NativeWorkerAdapter:
    """Shape for: the platform's planner can dispatch tasks to an external
    worker (e.g. over gRPC/REST/queue, matching however its existing
    exploit/recon workers are registered). Fill in
    `receive_task`/`send_finding` with the real transport once that
    interface is confirmed.
    """

    def __init__(self, run_task):
        self.run_task = run_task  # worker.run_task

    def receive_task(self, task_json: dict) -> Task:
        return Task(type=task_json["type"], target=task_json["target"],
                    params=task_json.get("params", {}))

    def handle(self, task_json: dict) -> dict:
        task = self.receive_task(task_json)
        finding = self.run_task(task)
        return self.send_finding(finding)

    def send_finding(self, finding: Finding) -> dict:
        return {"task_id": finding.task.id, "type": finding.task.type,
                "target": finding.task.target, "ok": finding.ok,
                "data": finding.data, "error": finding.error}


class PipelineAdapter:
    """Shape for: no worker-agent hook available, so instead we post-process
    the platform's existing scan output (whatever it already emits from its
    own recon passes) and pull crypto-relevant signals out of it, independent
    of our own discover/fingerprint workers. Schema below is a placeholder --
    swap in the real shape once you've seen a sample export from the
    platform you're integrating with.
    """

    def extract_tls_findings(self, platform_export: dict) -> list[Finding]:
        """Expected placeholder shape per host entry:
        {"host": "...", "port": 443, "tls": {"cipher": "...", "cert_pem": "..."}}
        """
        out = []
        for entry in platform_export.get("hosts", []):
            tls = entry.get("tls")
            if not tls:
                continue
            task = Task(type="fingerprint_tls", target=f"{entry['host']}:{entry.get('port', 443)}")
            out.append(Finding(task, ok=True, data={
                "host": entry["host"], "port": entry.get("port", 443),
                "sessions": [{"version": tls.get("version", "unknown"),
                              "cipher": tls.get("cipher", "unknown")}],
                "cert_der_hex": tls.get("cert_der_hex"),
            }))
        return out
