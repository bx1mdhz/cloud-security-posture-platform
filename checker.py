"""Cloud Security Posture Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [
    {'id': 'root-mfa-off', 'title': 'Cloud root/owner account has no MFA', 'severity': 'critical', 'category': 'iam', 'kind': 'eq', 'key': 'root_mfa_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable hardware MFA on the root/owner account today.'},
    {'id': 'root-used-daily', 'title': 'Root account is used for daily work', 'severity': 'critical', 'category': 'iam', 'kind': 'eq', 'key': 'root_used_for_daily_ops', 'values': ['true'], 'good': 'false', 'fix': 'Lock root away; use named IAM users/roles with MFA.'},
    {'id': 'root-access-keys', 'title': 'Root account has access keys', 'severity': 'critical', 'category': 'iam', 'kind': 'eq', 'key': 'root_access_keys_exist', 'values': ['true'], 'good': 'false', 'fix': 'Delete root access keys; root should have none.'},
    {'id': 'mfa-coverage-low', 'title': 'MFA coverage under 95% of human users', 'severity': 'high', 'category': 'iam', 'kind': 'lt', 'key': 'mfa_coverage_percent', 'values': ['95'], 'good': '100', 'fix': 'Enforce MFA for every human, no exceptions without expiry.'},
    {'id': 'password-policy-short', 'title': 'Password policy minimum length under 14', 'severity': 'medium', 'category': 'iam', 'kind': 'lt', 'key': 'password_min_length', 'values': ['14'], 'good': '16', 'fix': 'Require 14+ character passwords (or SSO + MFA only).'},
    {'id': 'password-reuse-weak', 'title': 'Password reuse prevention under 5 old passwords', 'severity': 'low', 'category': 'iam', 'kind': 'lt', 'key': 'password_reuse_prevention_count', 'values': ['5'], 'good': '12', 'fix': 'Prevent reuse of at least the last 12 passwords.'},
    {'id': 'inactive-users', 'title': 'Over 5% of users are inactive but enabled', 'severity': 'medium', 'category': 'iam', 'kind': 'gt', 'key': 'inactive_users_percent', 'values': ['5'], 'good': '1', 'fix': 'Disable/delete inactive users and keys monthly.'},
    {'id': 'too-many-admins', 'title': 'More than 5 full-admin users', 'severity': 'high', 'category': 'iam', 'kind': 'gt', 'key': 'admin_users_count', 'values': ['5'], 'good': '3', 'fix': 'Cut standing admins; use just-in-time elevation.'},
    {'id': 'wildcard-policies', 'title': 'Wildcard (*) admin policies exist', 'severity': 'high', 'category': 'iam', 'kind': 'gt', 'key': 'wildcard_policies_count', 'values': ['0'], 'good': '0', 'fix': 'Replace * policies with scoped least-privilege policies.'},
    {'id': 'key-rotation-slow', 'title': 'Access keys rotated less often than every 90 days', 'severity': 'high', 'category': 'iam', 'kind': 'gt', 'key': 'access_key_rotation_days', 'values': ['90'], 'good': '45', 'fix': 'Rotate access keys at least every 90 days, prefer roles.'},
    {'id': 'sso-off', 'title': 'No SSO / central identity for cloud access', 'severity': 'medium', 'category': 'iam', 'kind': 'eq', 'key': 'sso_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Use SSO so joiner/mover/leaver is controlled centrally.'},
    {'id': 'no-permission-boundaries', 'title': 'No permission boundaries / guardrail policies', 'severity': 'medium', 'category': 'iam', 'kind': 'eq', 'key': 'permission_boundaries_used', 'values': ['false'], 'good': 'true', 'fix': 'Cap maximum permissions with boundaries/SCPs.'},
    {'id': 'public-buckets', 'title': 'Public storage buckets exist', 'severity': 'critical', 'category': 'storage', 'kind': 'gt', 'key': 'public_buckets_count', 'values': ['0'], 'good': '0', 'fix': 'Make every bucket private; serve public content via CDN.'},
    {'id': 'bucket-encryption-low', 'title': 'Under 100% of buckets encrypted by default', 'severity': 'high', 'category': 'storage', 'kind': 'lt', 'key': 'bucket_encryption_percent', 'values': ['100'], 'good': '100', 'fix': 'Enforce default encryption on every bucket.'},
    {'id': 'storage-versioning-off', 'title': 'Storage versioning is off', 'severity': 'medium', 'category': 'storage', 'kind': 'eq', 'key': 'storage_versioning_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable versioning + Object Lock on important buckets.'},
    {'id': 'public-snapshots', 'title': 'Public disk/database snapshots exist', 'severity': 'critical', 'category': 'storage', 'kind': 'gt', 'key': 'public_snapshots_count', 'values': ['0'], 'good': '0', 'fix': 'Make snapshots private; they contain whole disks.'},
    {'id': 'database-public', 'title': 'A database is publicly accessible', 'severity': 'critical', 'category': 'storage', 'kind': 'eq', 'key': 'database_publicly_accessible', 'values': ['true'], 'good': 'false', 'fix': 'Put databases in private subnets with no public endpoint.'},
    {'id': 'backup-encryption-off', 'title': 'Backups are not encrypted', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'backup_encryption_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Encrypt backups with managed keys.'},
    {'id': 'open-ssh', 'title': 'Security groups open SSH (22) to the internet', 'severity': 'critical', 'category': 'network', 'kind': 'gt', 'key': 'open_ssh_security_groups', 'values': ['0'], 'good': '0', 'fix': 'Close SSH to the internet; use bastion/SSM/VPN.'},
    {'id': 'open-rdp', 'title': 'Security groups open RDP (3389) to the internet', 'severity': 'critical', 'category': 'network', 'kind': 'gt', 'key': 'open_rdp_security_groups', 'values': ['0'], 'good': '0', 'fix': 'Close RDP to the internet; use bastion/VPN with MFA.'},
    {'id': 'internet-ports-many', 'title': 'Over 10 ports open to the internet', 'severity': 'high', 'category': 'network', 'kind': 'gt', 'key': 'internet_open_ports_count', 'values': ['10'], 'good': '4', 'fix': 'Expose only the ports the public truly needs.'},
    {'id': 'flow-logs-off', 'title': 'VPC/network flow logs are off', 'severity': 'medium', 'category': 'network', 'kind': 'eq', 'key': 'vpc_flow_logs_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable flow logs for forensics and anomaly detection.'},
    {'id': 'workloads-public-subnet', 'title': 'Workloads run in public subnets', 'severity': 'medium', 'category': 'network', 'kind': 'eq', 'key': 'workloads_in_private_subnets', 'values': ['false'], 'good': 'true', 'fix': 'Run workloads privately behind a load balancer/NAT.'},
    {'id': 'waf-off', 'title': 'No WAF in front of public web apps', 'severity': 'medium', 'category': 'network', 'kind': 'eq', 'key': 'waf_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Put a WAF with managed rules in front of public apps.'},
    {'id': 'tls-min-old', 'title': 'Old TLS minimum version allowed on endpoints', 'severity': 'high', 'category': 'network', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['tls10', 'tls11', 'sslv3'], 'good': 'tls12', 'fix': 'Require TLS 1.2+ on load balancers and APIs.'},
    {'id': 'audit-trail-off', 'title': 'Cloud audit trail (CloudTrail-like) is off', 'severity': 'critical', 'category': 'logging', 'kind': 'eq', 'key': 'audit_trail_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable organisation-wide audit logging in every region.'},
    {'id': 'audit-retention-short', 'title': 'Audit log retention under 365 days', 'severity': 'medium', 'category': 'logging', 'kind': 'lt', 'key': 'audit_log_retention_days', 'values': ['365'], 'good': '400', 'fix': 'Keep audit logs at least a year, immutably.'},
    {'id': 'audit-logs-unencrypted', 'title': 'Audit logs are not encrypted', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'audit_logs_encrypted', 'values': ['false'], 'good': 'true', 'fix': 'Encrypt audit logs with a dedicated KMS key.'},
    {'id': 'audit-logs-mutable', 'title': 'Audit logs can be modified/deleted by admins', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'audit_logs_immutable', 'values': ['false'], 'good': 'true', 'fix': 'Store audit logs in a locked, separate security account.'},
    {'id': 'security-alerting-off', 'title': 'No alerting on critical cloud events', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'security_alerting_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Alert on root use, policy changes, public exposure.'},
    {'id': 'siem-not-integrated', 'title': 'Cloud logs do not reach the SIEM', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'siem_integration_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Ship cloud audit/security logs to your SIEM.'},
    {'id': 'backup-coverage-low', 'title': 'Under 95% of critical resources are backed up', 'severity': 'high', 'category': 'resilience', 'kind': 'lt', 'key': 'backup_coverage_percent', 'values': ['95'], 'good': '100', 'fix': 'Back up every critical resource with a policy, not by hand.'},
    {'id': 'restore-untested', 'title': 'Backups not restore-tested in over 90 days', 'severity': 'medium', 'category': 'resilience', 'kind': 'gt', 'key': 'backup_restore_test_age_days', 'values': ['90'], 'good': '30', 'fix': 'Test restores monthly; untested backups are hopes.'},
    {'id': 'no-cross-region-backup', 'title': 'No cross-region/cross-account backup copy', 'severity': 'medium', 'category': 'resilience', 'kind': 'eq', 'key': 'cross_region_backup_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Copy backups to a second region/account (ransomware).'},
    {'id': 'deletion-protection-off', 'title': 'Deletion protection is off on critical resources', 'severity': 'medium', 'category': 'resilience', 'kind': 'eq', 'key': 'deletion_protection_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable deletion protection on databases and buckets.'},
    {'id': 'tagging-coverage-low', 'title': 'Tagging coverage under 90%', 'severity': 'medium', 'category': 'governance', 'kind': 'lt', 'key': 'tagging_coverage_percent', 'values': ['90'], 'good': '97', 'fix': 'Tag owner/env/data-class on everything; enforce at creation.'},
    {'id': 'owner-tag-not-required', 'title': 'Owner tag is not required', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'owner_tag_required', 'values': ['false'], 'good': 'true', 'fix': 'Require an owner tag so findings reach a human.'},
    {'id': 'account-inventory-stale', 'title': 'Cloud account inventory is not current', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'cloud_account_inventory_current', 'values': ['false'], 'good': 'true', 'fix': 'Keep a live inventory of every account/subscription.'},
    {'id': 'no-multi-account-strategy', 'title': 'No multi-account landing-zone strategy', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'multi_account_strategy', 'values': ['false'], 'good': 'true', 'fix': 'Separate prod/dev/security accounts with guardrails.'},
    {'id': 'no-org-guardrails', 'title': 'No organisation guardrails (SCPs/policies)', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'org_guardrails_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Block public exposure and log tampering at org level.'},
    {'id': 'config-rules-off', 'title': 'Cloud config rules / posture checks are off', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'config_rules_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable config rules (CIS) with auto-remediation where safe.'},
    {'id': 'findings-not-prioritised', 'title': 'Security findings are not prioritised by risk', 'severity': 'medium', 'category': 'findings', 'kind': 'eq', 'key': 'findings_prioritised_by_risk', 'values': ['false'], 'good': 'true', 'fix': 'Rank findings by exploitability + data sensitivity.'},
    {'id': 'no-remediation-sla', 'title': 'No remediation SLA by severity', 'severity': 'medium', 'category': 'findings', 'kind': 'eq', 'key': 'remediation_sla_defined', 'values': ['false'], 'good': 'true', 'fix': 'Set SLAs: critical days, high weeks, and measure ageing.'},
    {'id': 'critical-findings-open', 'title': 'Critical findings are open', 'severity': 'critical', 'category': 'findings', 'kind': 'gt', 'key': 'critical_findings_open', 'values': ['0'], 'good': '0', 'fix': 'Fix or formally risk-accept every critical finding.'},
    {'id': 'high-findings-old', 'title': 'Oldest high finding is over 30 days old', 'severity': 'high', 'category': 'findings', 'kind': 'gt', 'key': 'oldest_high_finding_age_days', 'values': ['30'], 'good': '7', 'fix': 'Ageing highs become breaches; escalate past SLA.'},
    {'id': 'kms-rotation-off', 'title': 'KMS key rotation is off', 'severity': 'medium', 'category': 'encryption', 'kind': 'eq', 'key': 'kms_key_rotation_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable automatic yearly KMS key rotation.'},
    {'id': 'secrets-in-repos', 'title': 'Secrets found in code repositories', 'severity': 'critical', 'category': 'encryption', 'kind': 'eq', 'key': 'secrets_found_in_repositories', 'values': ['true'], 'good': 'false', 'fix': 'Rotate leaked secrets now and add secret scanning.'},
    {'id': 'image-scanning-off', 'title': 'Container image scanning is off', 'severity': 'medium', 'category': 'workloads', 'kind': 'eq', 'key': 'container_image_scanning_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Scan images in registry and block critical CVEs.'},
    {'id': 'vuln-scanning-off', 'title': 'No vulnerability scanning of cloud workloads', 'severity': 'high', 'category': 'workloads', 'kind': 'eq', 'key': 'vulnerability_scanning_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Scan hosts/containers continuously for known CVEs.'},
    {'id': 'cis-benchmark-unchecked', 'title': 'CIS cloud benchmark not checked', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'cis_benchmark_checked', 'values': ['false'], 'good': 'true', 'fix': 'Run the CIS benchmark and track the score over time.'},
]


def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
