# Cloud Security Posture Platform

Cloud security posture (CSPM) platform: IAM/MFA/root, public storage, network exposure, encryption, audit logging, backup, tagging/ownership and multi-account governance — with risk prioritisation, a phased remediation roadmap, dashboard, history and reports.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "root_mfa_enabled = false" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Extra module: roadmap.py

Prioritisation/analytics wired into the web report, the `/dashboard`
page, the CLI roadmap output and the Markdown report.

## Checks (50)

- [critical] Cloud root/owner account has no MFA (iam)
- [critical] Root account is used for daily work (iam)
- [critical] Root account has access keys (iam)
- [high] MFA coverage under 95% of human users (iam)
- [medium] Password policy minimum length under 14 (iam)
- [low] Password reuse prevention under 5 old passwords (iam)
- [medium] Over 5% of users are inactive but enabled (iam)
- [high] More than 5 full-admin users (iam)
- [high] Wildcard (*) admin policies exist (iam)
- [high] Access keys rotated less often than every 90 days (iam)
- [medium] No SSO / central identity for cloud access (iam)
- [medium] No permission boundaries / guardrail policies (iam)
- [critical] Public storage buckets exist (storage)
- [high] Under 100% of buckets encrypted by default (storage)
- [medium] Storage versioning is off (storage)
- [critical] Public disk/database snapshots exist (storage)
- [critical] A database is publicly accessible (storage)
- [high] Backups are not encrypted (storage)
- [critical] Security groups open SSH (22) to the internet (network)
- [critical] Security groups open RDP (3389) to the internet (network)
- [high] Over 10 ports open to the internet (network)
- [medium] VPC/network flow logs are off (network)
- [medium] Workloads run in public subnets (network)
- [medium] No WAF in front of public web apps (network)
- [high] Old TLS minimum version allowed on endpoints (network)
- [critical] Cloud audit trail (CloudTrail-like) is off (logging)
- [medium] Audit log retention under 365 days (logging)
- [high] Audit logs are not encrypted (logging)
- [high] Audit logs can be modified/deleted by admins (logging)
- [high] No alerting on critical cloud events (logging)
- [medium] Cloud logs do not reach the SIEM (logging)
- [high] Under 95% of critical resources are backed up (resilience)
- [medium] Backups not restore-tested in over 90 days (resilience)
- [medium] No cross-region/cross-account backup copy (resilience)
- [medium] Deletion protection is off on critical resources (resilience)
- [medium] Tagging coverage under 90% (governance)
- [medium] Owner tag is not required (governance)
- [high] Cloud account inventory is not current (governance)
- [medium] No multi-account landing-zone strategy (governance)
- [high] No organisation guardrails (SCPs/policies) (governance)
- [high] Cloud config rules / posture checks are off (governance)
- [medium] Security findings are not prioritised by risk (findings)
- [medium] No remediation SLA by severity (findings)
- [critical] Critical findings are open (findings)
- [high] Oldest high finding is over 30 days old (findings)
- [medium] KMS key rotation is off (encryption)
- [critical] Secrets found in code repositories (encryption)
- [medium] Container image scanning is off (workloads)
- [high] No vulnerability scanning of cloud workloads (workloads)
- [medium] CIS cloud benchmark not checked (governance)

## License

MIT — see [LICENSE](LICENSE).
