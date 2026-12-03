"""Turns Findings into a CycloneDX CBOM. Network findings (fingerprint_tls/
fingerprint_ssh) go through pqwatch/cbom.py's Inventory, which already knows
the CycloneDX shape and PQ-status logic for endpoints. Findings from the
other three surfaces -- filesystem, application code, key vault -- don't fit
that endpoint model (no host:port to key off), so build_extra_components
emits CycloneDX components/dependencies for them directly, using the same
SAFE/WEAK/UNKNOWN vocabulary and signature_status()/kex_status() helpers so
every surface lands in one consistent taxonomy.
"""
import hashlib
import re
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "pqwatch"))
import cbom  # noqa: E402

PRIORITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "REVIEW": 2, "OK": 3}


def build_inventory(findings):
    inv = cbom.Inventory()
    for f in findings:
        if not f.ok or f.task.type not in ("fingerprint_tls", "fingerprint_ssh", "fingerprint_starttls"):
            continue
        d = f.data
        if f.task.type == "fingerprint_starttls" and d.get("plaintext_only"):
            continue  # no crypto to model as an endpoint; surfaced as its own row below
        if f.task.type in ("fingerprint_tls", "fingerprint_starttls"):
            ep = inv.endpoint("starttls" if f.task.type == "fingerprint_starttls" else "tls",
                               d["host"], d["port"])
            ep["names"].add(d["host"])
            ep["clients"].add("agent-probe")
            for s in d.get("sessions", []):
                kex = d.get("negotiated_group", "unknown")
                ep["sessions"].add((s["version"], s["cipher"], kex))
            if d.get("cert_der_hex"):
                der = bytes.fromhex(d["cert_der_hex"])
                inv.add_cert(ep, der, "probed")
                # Cert subject CN, when present, is a far more stable
                # identifier than the IP:port a direct-target probe used --
                # ports here are often random (lab/CMDB-known services on
                # non-well-known ports), so matching an asset registry or a
                # real CMDB by hostname only works if the hostname is
                # actually captured, not just the address dialed.
                digest = hashlib.sha256(der).hexdigest()
                subject = inv.certs.get(digest, {}).get("subject", "")
                cn = re.search(r"CN=([^,]+)", subject)
                if cn:
                    ep["names"].add(cn.group(1).strip())
        elif f.task.type == "fingerprint_ssh":
            ep = inv.endpoint("ssh", d["host"], d["port"])
            ep["clients"].add("agent-probe")
            kex = ",".join(d.get("kex_algorithms", [])) or "unknown"
            enc = ",".join(d.get("encryption_algorithms", [])) or "unknown"
            ep["sessions"].add(("2.0", enc, kex))
            for algo in d.get("server_host_key_algorithms", []):
                ep.setdefault("hostkeys", set()).add(algo)
    return inv


def _key_status_for_bits(label, bits):
    """signature_status() keys off algorithm name alone; for RSA we also
    want key size to matter, since RSA-4096 and RSA-1024 aren't the same
    classical-vs-quantum story (both eventually fall to Shor's algorithm,
    but a small RSA key is also weak *today*, which is worth flagging
    separately via REVIEW vs the baseline WEAK).
    """
    status = cbom.signature_status(label)
    if status == cbom.WEAK and label.startswith("RSA") and bits and bits < 2048:
        return cbom.WEAK, "classical and below the 2048-bit modern minimum"
    return status, None


def build_extra_components(findings):
    """Returns (components: list[dict], dependencies: dict[ref, list[ref]],
    rows: list[tuple]) for filesystem/code/vault findings, in the same shape
    cbom.Inventory.cyclonedx() uses, so orchestrator.py can merge them in.
    `rows` mirrors Inventory.summary()'s row shape for a combined printout.
    """
    components, depends, rows = {}, {}, []

    # Pre-pass: index every cert/key path the filesystem surface actually
    # found in *this same run*, by basename, so a path a code file merely
    # references can be correlated against what's really on disk -- and
    # carry its priority/status along, since "references a path" and
    # "references a path that's a known-weak RSA-1024 key" are different
    # findings.
    fs_by_basename = {}
    for f in findings:
        if not f.ok or f.task.type not in ("scan_filesystem_certs", "scan_remote_filesystem"):
            continue
        for c in f.data.get("certs", []):
            status, _ = _key_status_for_bits(c["key"], c.get("bits"))
            fs_by_basename[os.path.basename(c["path"])] = {
                "path": c["path"], "what": c["key"], "status": status}
        for k in f.data.get("keys", []):
            label = {"RSA": f"RSA-{k.get('bits') or '?'}", "Ed25519": "Ed25519"}.get(k["type"], k["type"])
            status, _ = _key_status_for_bits(label, k.get("bits"))
            fs_by_basename[os.path.basename(k["path"])] = {
                "path": k["path"], "what": label, "status": status}

    def add(ref, name, properties, location=None, status=None):
        item = components.setdefault(ref, {"type": "cryptographic-asset", "bom-ref": ref,
                                            "name": name, "cryptoProperties": properties})
        if status:
            item["properties"] = [{"name": "pqwatch:quantumStatus", "value": status}]
        if location:
            seen = item.setdefault("evidence", {}).setdefault("occurrences", [])
            if {"location": location} not in seen:
                seen.append({"location": location})
        return ref

    def algorithm(name, primitive, status, location=None):
        return add(f"algorithm:{primitive}:{name}", name,
                   {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}},
                   location, status)

    for f in findings:
        if not f.ok:
            continue
        d = f.data

        if f.task.type == "scan_pcap":
            rows.extend(tuple(r) for r in d.get("rows", []))
            for c in d.get("components", []):
                components[c["bom-ref"]] = c
            for dep in d.get("dependencies", []):
                depends[dep["ref"]] = dep["dependsOn"]

        elif f.task.type == "fingerprint_starttls" and d.get("plaintext_only"):
            loc = f"{d['host']}:{d['port']}"
            algorithm(f"plaintext {d['protocol']}", "other", cbom.WEAK, loc)
            rows.append((PRIORITY_ORDER["HIGH"], "HIGH", "starttls", loc, "-",
                         f"plaintext {d['protocol']}", "-", 0,
                         f"no STARTTLS/TLS offered at all on this {d['protocol']} service -- "
                         f"everything on it travels in the clear"))

        elif f.task.type == "scan_dependency_manifests":
            for lib in d.get("outdated_libraries", []):
                loc = f"{lib['manifest']} ({lib['ecosystem']}:{lib['name']}@{lib['version']})"
                algorithm(f"{lib['name']} {lib['version']}", "other", cbom.WEAK, loc)
                rows.append((PRIORITY_ORDER["HIGH"], "HIGH", "manifest", lib["manifest"], "-",
                             f"{lib['name']} {lib['version']}", "-", 0, lib["reason"]))

        elif f.task.type == "scan_installed_crypto_libs":
            for lib in d.get("libraries", []):
                loc = f"{d['host']}:{lib['name']}"
                status = cbom.WEAK if lib["weak"] else cbom.SAFE
                algorithm(f"{lib['name']} {lib['version']}", "other", status, loc)
                priority = "HIGH" if lib["weak"] else "OK"
                reason = lib["reason"] or "currently-installed version, nothing flagged"
                rows.append((PRIORITY_ORDER[priority], priority, "libs", loc, "-",
                             f"{lib['name']} {lib['version']}", "-", 0, reason))

        elif f.task.type in ("scan_filesystem_certs", "scan_remote_filesystem"):
            where = f"filesystem://{d['root']}"
            for c in d.get("certs", []):
                # A bundle file holds more than one certificate (a leaf
                # shipped with its issuing chain); each needs its own ref
                # and its own row, or a weak intermediate in the middle of
                # an otherwise-fine chain goes completely unreported.
                is_chain = c.get("chain_length", 1) > 1
                loc = f"{c['path']}#{c['chain_position']}" if is_chain else c["path"]
                status, note = _key_status_for_bits(c["key"], c.get("bits"))
                key_alg = algorithm(c["key"], "signature", status, loc)
                sig_status, _ = _key_status_for_bits(c["signature"], None)
                sig_alg = algorithm(c["signature"], "signature", sig_status, loc)
                material = {"type": "public-key", "algorithmRef": key_alg}
                if c.get("bits"):
                    material["size"] = c["bits"]
                key_ref = add(f"key:fs:{loc}", f"public key in {loc}",
                               {"assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": material}, loc)
                ref = add(f"certificate:fs:{loc}", c["subject"],
                           {"assetType": "certificate", "certificateProperties": {
                               "subjectName": c["subject"], "signatureAlgorithmRef": sig_alg,
                               "subjectPublicKeyRef": key_ref, "certificateFormat": "X.509"}},
                          loc)
                depends[ref] = sorted({key_ref, sig_alg})
                depends[key_ref] = [key_alg]
                priority = "HIGH" if status == cbom.WEAK else \
                           "REVIEW" if status == cbom.UNKNOWN else "OK"
                reason = note or ("classical algorithm, no near-term break but not quantum-resistant"
                                  if status == cbom.WEAK else "certificate on disk")
                if is_chain:
                    reason = f"[{c['chain_position']} of {c['chain_length']}-cert chain] " + reason
                rows.append((PRIORITY_ORDER[priority], priority, "fs",
                             loc, c["subject"], c["key"], c["signature"], 0, reason))
            for k in d.get("keys", []):
                label = {"RSA": f"RSA-{k.get('bits') or '?'}" , "Ed25519": "Ed25519"}.get(k["type"], k["type"])
                status, note = _key_status_for_bits(label, k.get("bits"))
                ref = algorithm(label, "signature", status, k["path"])
                priority = "HIGH" if status == cbom.WEAK else "REVIEW" if status == cbom.UNKNOWN else "OK"
                rows.append((PRIORITY_ORDER[priority], priority, "fs", k["path"], "-", label,
                             "-", 0, note or "private key on disk"))
            for hk in d.get("ssh_host_keys", []):
                status = cbom.signature_status(hk["algorithm"])
                algorithm(hk["algorithm"], "signature", status, hk["path"])
                priority = "HIGH" if status == cbom.WEAK else "REVIEW" if status == cbom.UNKNOWN else "OK"
                rows.append((PRIORITY_ORDER[priority], priority, "fs", hk["path"], "-",
                             hk["algorithm"], "-", 0, "ssh host key on disk"))
            for ks in d.get("keystores", []):
                if ks.get("locked"):
                    rows.append((PRIORITY_ORDER["REVIEW"], "REVIEW", "fs", ks["path"], "-",
                                 f"{ks['type']} keystore", "-", 0,
                                 "password-protected, not opened with any common default -- "
                                 "contents unknown, needs the real credential to inspect"))
                    continue
                if ks.get("password_was_default"):
                    rows.append((PRIORITY_ORDER["HIGH"], "HIGH", "fs", ks["path"], "-",
                                 f"{ks['type']} keystore", "-", 0,
                                 f"opened with the well-known default password "
                                 f"('{ks['password_guessed']}') -- the keystore password was never changed"))
                for e in ks.get("entries", []):
                    if not e.get("key"):
                        continue
                    status, note = _key_status_for_bits(e["key"], None)
                    loc = f"{ks['path']}#{e['alias']}"
                    algorithm(e["key"], "signature", status, loc)
                    priority = "HIGH" if status == cbom.WEAK else "REVIEW" if status == cbom.UNKNOWN else "OK"
                    rows.append((PRIORITY_ORDER[priority], priority, "fs", loc, "-",
                                 e["key"], e.get("signature") or "-", 0,
                                 note or f"{e.get('entry_type', 'entry')} in a {ks['type']} keystore"))

        elif f.task.type == "scan_code_crypto":
            where = f"code://{d['root']}"
            by_file = {}
            for h in d.get("hits", []):
                by_file.setdefault(h["file"], []).append(h)
            for path, hits in by_file.items():
                worst = min(hits, key=lambda h: {"WEAK": 0, "UNKNOWN": 1, "SAFE_CLASSICAL": 2,
                                                   "OK": 3, "SAFE": 4}.get(h["status"], 1))
                algos = sorted({h["algorithm"] for h in hits})
                for h in hits:
                    status = {"WEAK": cbom.WEAK, "SAFE": cbom.SAFE, "OK": cbom.SAFE,
                               "SAFE_CLASSICAL": cbom.WEAK, "UNKNOWN": cbom.UNKNOWN}[h["status"]]
                    algorithm(h["algorithm"], "other", status, f"{path}:{h['line']}")
                priority = "HIGH" if worst["status"] == "WEAK" else \
                           "REVIEW" if worst["status"] in ("UNKNOWN", "SAFE_CLASSICAL") else "OK"
                reason = f"found {worst['algorithm']} ({worst['status'].lower()})"
                rows.append((PRIORITY_ORDER[priority], priority, "code", path, "-",
                             ",".join(algos), "-", 0, reason))

            for ref in d.get("key_references", []):
                loc = f"{ref['file']}:{ref['line']}"
                if ref["kind"] == "embedded_key":
                    algorithm("embedded private key", "other", cbom.WEAK, loc)
                    rows.append((PRIORITY_ORDER["HIGH"], "HIGH", "code", loc, "-",
                                 "embedded private key", "-", 0,
                                 "private key material pasted directly into source, not loaded from a vault/file"))
                else:
                    on_disk = fs_by_basename.get(os.path.basename(ref["referenced_path"]))
                    if on_disk:
                        priority = "HIGH" if on_disk["status"] == cbom.WEAK else "REVIEW"
                        reason = (f"references {on_disk['path']} on disk -- "
                                  f"{on_disk['what']}, confirmed by the filesystem scan")
                    else:
                        priority, reason = "REVIEW", (
                            f"references {ref['referenced_path']}, not confirmed by this run's "
                            "filesystem scan (different host, or outside the scanned root)")
                    rows.append((PRIORITY_ORDER[priority], priority, "code", loc, "-",
                                 "key file reference", "-", 0, reason))

        elif f.task.type == "scan_vault":
            for m in d.get("mounts", []):
                mount, mtype = m["mount"], m["type"]
                where = f"vault://{d['url']}/{mount}"

                if mtype == "transit":
                    for k in m.get("keys", []):
                        if "error" in k:
                            continue
                        status_label = k["status"]
                        status = {"OK": cbom.SAFE, "WEAK": cbom.WEAK,
                                   "REVIEW": cbom.UNKNOWN, "UNKNOWN": cbom.UNKNOWN}[status_label]
                        algorithm(k["type"], "unknown", status, where)
                        priority = "HIGH" if status_label == "WEAK" else \
                                   "REVIEW" if status_label in ("REVIEW", "UNKNOWN") else "OK"
                        rows.append((PRIORITY_ORDER[priority], priority, "vault",
                                     f"{mount}/{k['name']}", "-", k["type"], "-", 0,
                                     "classical key type" if status_label == "WEAK" else
                                     "symmetric, quantum-resistant at this size" if status_label == "OK" else
                                     "unrecognized key type"))

                elif mtype == "pki" and m.get("ca"):
                    ca = m["ca"]
                    status = cbom.signature_status(ca["key"])
                    algorithm(ca["key"], "signature", status, where)
                    priority = "HIGH" if status == cbom.WEAK else \
                               "REVIEW" if status == cbom.UNKNOWN else "OK"
                    rows.append((PRIORITY_ORDER[priority], priority, "vault", f"{mount}/ca",
                                 ca["subject"], ca["key"], ca["signature"], 0,
                                 f"internal root CA, {m.get('issued_certificates', 0)} certs issued from it"
                                 if status == cbom.WEAK else "internal root CA"))

                elif mtype == "kv":
                    for exposed in m.get("exposed_private_keys", []):
                        rows.append((PRIORITY_ORDER["HIGH"], "HIGH", "vault",
                                     f"{mount}/{exposed['path']}", "-", "raw private key", "-", 0,
                                     f"private key material stored as a plaintext secret "
                                     f"(field '{exposed['field']}'), not a managed key"))

    return list(components.values()), depends, rows


def _shorten(text, width):
    return text if len(text) <= width else "…" + text[-(width - 1):]


def print_extra_summary(rows):
    if not rows:
        return
    line = "{:<7} {:<6} {:<36} {:<30} {:<16} {}"
    print(line.format("PRIORITY", "VIA", "LOCATION", "ALGORITHM/TYPE", "SIG/CIPHER", "REASON"))
    for row in sorted(rows):
        _, priority, via, location, _name, algo, sig, _clients, reason = row
        print(line.format(priority, via, _shorten(location, 36), algo[:30], sig[:16], reason))
    print(f"\n{len(rows)} additional findings across filesystem/code/vault surfaces")
