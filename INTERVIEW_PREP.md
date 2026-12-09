# CloudShield – Interview Preparation

## 1-minute explanation
"CloudShield is a cloud security monitoring system I built in Python. It reads AWS CloudTrail logs, cleans them, and detects suspicious activity in two ways: seven rule-based detections like brute-force logins, access-denied probing and risky IAM changes, and an Isolation Forest model that flags unusual user activity. Alerts get a severity, are stored in SQLite, and an admin can review, resolve and add notes in a Streamlit dashboard. It can also notify through AWS SNS. It works on simulated logs without AWS, and it never auto-blocks anything, because remediation needs admin approval."

## 2-minute explanation (add this)
"Logs go through a processor that parses JSON/CSV, extracts time, user, IP, event and outcome, handles missing or invalid records, removes duplicates and sanitises text because logs are untrusted input. The rule engine uses thresholds and time windows, for example five failed logins in ten minutes, so one typo isn't an alert. For ML I make one row per user per hour with counts like failed logins and access-denied, and train an unsupervised Isolation Forest. I don't claim an accuracy because there are no labels; I explain false positives and false negatives. If an anomaly and a rule fire in the same hour, severity goes up. On my simulated data all seven planted scenarios were caught, along with three false positives."

## Workflow
Collect (CloudTrail/CloudWatch/sample) → parse & clean → SQLite → rules + features → Isolation Forest → alerts (dedupe by key) → notify (local log / SNS) → dashboard (review, resolve, notes).

## Cloud
* **Cloud computing**: renting computing, storage and services over the internet, pay-as-you-use.
* **AWS**: Amazon's cloud platform. **IAM**: controls who can do what (users, roles, policies). **Least privilege**: give only the permissions needed; my reader user only has LookupEvents, FilterLogEvents, Publish.
* **CloudTrail**: records API calls/account activity (who, what, when, from where). **CloudWatch**: monitoring and log storage/alarms. **SNS**: sends notifications (email/SMS) via topics.
* **Cloud log / event**: a record of one action, e.g. ConsoleLogin or TerminateInstances.

## Cybersecurity
* **Security event**: any recorded action relevant to security. **Threat detection**: finding signs of attack in events.
* **Unauthorised access attempt**: trying to use resources without permission. **Access-denied event**: AWS refused the action (AccessDenied).
* **Incident alert**: notification that something suspicious needs investigation.
* **False positive**: alert on harmless activity. **False negative**: real attack missed. Lowering thresholds cuts negatives but adds positives.

## Machine learning
* **Isolation Forest**: builds random trees; unusual points get isolated with fewer splits, so they get a higher anomaly score. Unsupervised.
* **Feature extraction**: converting raw logs into numbers per user-hour (failed logins, unique IPs...).
* **Anomaly score**: how unusual a window is; I flip sklearn's score so higher = more unusual.
* **Why ML**: catches unusual combinations no rule was written for.
* **Limitations**: flags unusual not malicious, needs baseline data, false positives (about 5% by design), can't extrapolate beyond training range, not an attack classifier.

## Technical Q&A
1. **Why not flag every failed login?** Typos are normal; thresholds + time window reduce false positives.
2. **How do you avoid trusting logs?** Strip control characters, limit length, parameterised SQL, never execute log content.
3. **Why unsupervised?** No labelled CloudTrail dataset; labels would be needed for Random Forest.
4. **Leakage?** No labelled test set or accuracy claimed; an optional time-split mode fits only on earlier data.
5. **How are duplicate alerts avoided?** Each alert has a hash key (rule + user + time); the DB column is UNIQUE.
6. **Why no auto-blocking?** Wrong automation can lock out real users; remediation requires an admin.
7. **How would you scale?** EventBridge/Lambda ingestion, S3 + Athena, per-user baselines.
8. **What did tests teach you?** Isolation Forest ignores features constant in training and can't extrapolate, so I fit on all windows by default.

## HR questions
* **Why this project?** Cloud and security are in demand; I wanted something defensive and practical.
* **Biggest challenge?** Reducing false positives; and finding the Isolation Forest extrapolation issue through a failing test.
* **What did you learn?** AWS IAM/CloudTrail basics, log analysis, ML limits, testing, safe credential handling.
* **Teamwork/next steps?** Would add real-time ingestion and review rules with a security team.

## Resume description
**CloudShield – Cloud Security Monitoring System** | Python, AWS (CloudTrail, CloudWatch, IAM, SNS), scikit-learn, Streamlit, SQLite
• Built a log-analysis pipeline that parses, cleans and dedupes CloudTrail events and applies 7 threshold-based detection rules.
• Added Isolation Forest anomaly detection on per-user hourly features, with explainable reasons and severity corroboration.
• Built alert workflow (review/resolve/notes), 6-page Streamlit dashboard, SNS notifications and 31 pytest tests.

## GitHub description
Cloud security monitoring: AWS CloudTrail log analysis, rule-based detection, Isolation Forest anomaly detection, alert management and Streamlit dashboard.
