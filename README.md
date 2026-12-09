# 🛡️ CloudShield – Cloud Security Monitoring & Intelligent Threat Detection

A defensive security tool that reads AWS CloudTrail-style logs, detects suspicious behaviour with
**7 rule-based detections** and **Isolation Forest anomaly detection**, stores alerts in SQLite and shows
everything in a 6-page Streamlit dashboard.

> ⚠️ The included `data/sample_logs.*` files are **SIMULATED** (made by `generate_sample_data.py`). They are not real AWS events.
> The dashboard shows a banner telling you whether data is simulated or real.
> CloudShield only **alerts**. It never blocks IPs or changes AWS permissions.

## Architecture
```mermaid
flowchart LR
    A[AWS CloudTrail / CloudWatch Logs] --> C[aws/ collectors]
    S[Sample JSON/CSV - simulated] --> P[services/log_processor.py<br/>parse, clean, dedupe, sanitize]
    C --> P
    P --> DB[(SQLite)]
    DB --> R[detection/rule_engine.py<br/>R001-R007]
    DB --> F[feature_extraction.py] --> M[anomaly_detection.py<br/>Isolation Forest]
    R --> AL[services/alert_service.py]
    M --> AL
    AL --> DB
    AL --> N[notification_service.py<br/>local log + optional AWS SNS]
    DB --> UI[Streamlit dashboard - app.py + views/]
```

## Folder guide
| Path | Purpose |
|---|---|
| `app.py` | Dashboard entry point (sidebar navigation) |
| `views/` | One file per dashboard page (named `views`, not `pages`, so Streamlit's auto-multipage doesn't clash) |
| `aws/` | boto3 collectors (CloudTrail `LookupEvents`, CloudWatch `FilterLogEvents`), session helper |
| `services/` | `log_processor` (clean logs), `alert_service`, `notification_service`, `auth`, `pipeline` (glue) |
| `detection/` | `rule_engine`, `feature_extraction`, `anomaly_detection` |
| `database/` | `models.py` (schema), `db.py` (all queries) |
| `data/` | Simulated sample logs |
| `models/` | Saved Isolation Forest (`anomaly_model.pkl`, created on first run) |
| `tests/` | pytest suite |
| `generate_sample_data.py` | Rebuilds the simulated logs (seeded, reproducible) |

## Install & run (Windows)
```powershell
cd CloudShield
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
streamlit run app.py
```
First launch automatically loads the simulated logs, so no AWS account is needed.

Run tests: `python -m pytest -q`

## Detection rules
| ID | Detects | Severity logic |
|---|---|---|
| R001 | ≥5 failed console logins by one user in 10 min | Medium; High at ≥10 |
| R002 | Successful login within 10 min after an R001 burst | Critical |
| R003 | Successful login outside business hours from an IP the user never used before (needs history) | Medium |
| R004 | ≥5 AccessDenied events by one user in 10 min | Medium; High at ≥10 |
| R005 | Sensitive IAM change | Medium; High off-hours; Critical if AdministratorAccess |
| R006 | ≥5 delete/modify actions by one user in 10 min | High |
| R007 | ≥40 API calls by one user in 5 min | Medium; High at ≥120 |

A single failed login, or 4 failed logins, is **not** an alert (false-positive control). Thresholds are editable in Settings.

## Machine learning
* **Unsupervised** Isolation Forest, **no labels**. Features per (user, 1-hour window): total events, failed/successful logins, access-denied, unique IPs, unique event names, IAM events, modify events, off-hours events.
* Flags windows that are *unusual*, not proven attacks. `contamination` (default 5%) means about 5% of windows are always flagged, so **false positives are expected** (see Limitations).
* No accuracy numbers are claimed: there is no labelled ground truth. A Random Forest was deliberately **not** added because no suitable labelled CloudTrail dataset is included, so a classifier would not be justified.
* Anomaly alert becomes **High** if a rule alert exists for the same user in the same hour (corroboration), otherwise Medium.

## AWS setup (low cost, test account only)
Check the current AWS pricing pages before creating anything; free-tier terms change. Typical low-cost approach:
1. Create a **separate test AWS account** or use one with no production data. Turn on a billing alert (Billing → Budgets, e.g. $1).
2. Never use root keys. Create an IAM user `cloudshield-reader`, enable MFA, and attach **only** this policy (least privilege):
```json
{ "Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": ["cloudtrail:LookupEvents"], "Resource": "*"},
  {"Effect": "Allow", "Action": ["logs:FilterLogEvents"], "Resource": "arn:aws:logs:ap-south-1:<ACCOUNT_ID>:log-group:cloudtrail-logs:*"},
  {"Effect": "Allow", "Action": ["sns:Publish"], "Resource": "arn:aws:sns:ap-south-1:<ACCOUNT_ID>:cloudshield-alerts"} ]}
```
3. Install AWS CLI, run `aws configure --profile cloudshield` (keys stay in `~/.aws`, never in this project), set `AWS_PROFILE=cloudshield` in `.env`.
4. CloudTrail **Event history** (last 90 days of management events) works without creating a trail. For CloudWatch: create a trail that sends logs to log group `cloudtrail-logs` (a trail and CloudWatch ingestion can incur charges).
5. SNS (optional): create topic `cloudshield-alerts`, subscribe your email, confirm it, then set `ENABLE_SNS=true` and `SNS_TOPIC_ARN` in `.env`.
6. Dashboard → Settings → Data source → "AWS CloudTrail (real)" → Load & analyze.

## Security design
Credentials only via AWS CLI profile/env vars · `.env`, `*.db`, logs are git-ignored · all log fields are treated as untrusted text (control characters stripped, length limited, never executed) · parameterised SQL only · foreign keys on · admin actions gated by `ADMIN_PASSWORD` (constant-time compare, password never stored; empty = local demo mode) · no automatic remediation.

## Database tables
`users`, `security_events`, `detection_rules`, `security_alerts`, `anomaly_results`, `investigation_notes`, `settings` (PK/FK/timestamps).

## Testing results
31 automated tests (`python -m pytest -q`) cover: valid/invalid/missing-field/duplicate log records, sanitisation, JSON-lines and CSV loading, each rule with below-threshold cases, ML flagging and feature counts, DB dedupe, alert status/notes, foreign keys, SQL-injection-like text, local notifications. Dashboard pages were smoke-tested with Streamlit's `AppTest`.
**Not tested:** the live AWS collectors and SNS (they need real credentials). Test them yourself on a test account.

Result on the simulated data: 510 valid events (+3 invalid, 1 duplicate removed) → 9 rule alerts (all 7 planted scenarios caught) and 10 ML anomaly windows (the 7 planted scenarios plus 3 benign windows = false positives).

## Limitations
* Simulated data is tiny and clean; real accounts are noisier, so thresholds need tuning.
* Isolation Forest flags "unusual", cannot explain intent, cannot detect everything (false negatives) and cannot extrapolate beyond the range it was fitted on.
* Business-hours rule uses UTC hours (configurable), not per-user time zones.
* Rules look at CloudTrail management events only; no network or data-event analysis.
* Alerts are batch-generated when you press "Load & analyze", not real-time streaming.

## Future improvements
Scheduled/real-time ingestion (Lambda/EventBridge), per-user baselines, GeoIP lookup, labelled-dataset classifier, SSO login for the dashboard, approval-based remediation workflow.

## Screenshots
<img width="1905" height="1012" alt="Screenshot 2026-12-09 144028" src="https://github.com/user-attachments/assets/213a7563-fe88-4633-a0b5-4ef339b6d062" />
<img width="1911" height="1013" alt="Screenshot 2026-12-09 144052" src="https://github.com/user-attachments/assets/9f41d953-3a7a-4f31-87f6-fa1b31252492" />
<img width="1917" height="1006" alt="Screenshot 2026-12-09 144107" src="https://github.com/user-attachments/assets/5120622d-88ff-48fb-88cb-0fab2e5d6fed" />
<img width="1917" height="1016" alt="Screenshot 2026-12-09 144121" src="https://github.com/user-attachments/assets/ade0e2b4-b6da-4621-b163-cc366d3aaadb" />
<img width="1917" height="1016" alt="Screenshot 2026-12-09 144137" src="https://github.com/user-attachments/assets/73196a77-5e53-40f7-8786-1dfc8fe9cb4b" />
<img width="1917" height="1018" alt="Screenshot 2026-12-09 144150" src="https://github.com/user-attachments/assets/75435899-cb65-4f79-81e7-f1b3e082c54b" />
