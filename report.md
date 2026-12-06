# OAuth App Hunting Report

**Generated:** 2026-12-05 21:44:21

**Environment:** Synthetic Microsoft Entra ID logs

## 1. Scan Summary

- Valid records: 6
- Skipped records: 2
- Flagged records: 5
- Not flagged: 1

## 2. Flagged Applications

| Application | Publisher Verified | Risk Score | Severity |
|---|---|---|---|
| Fake Meeting Assistant | False | 100/100 | CRITICAL |
| Unknown Mail App | False | 50/100 | HIGH |
| Email Reader | True | 30/100 | MEDIUM |
| Duplicate Permission App | True | 30/100 | MEDIUM |
| Recovery Test App | True | 30/100 | MEDIUM |

## 3. Detailed Findings

### Fake Meeting Assistant

- Application ID: test-004
- Publisher Verified: False
- Risk Score: 100/100
- Severity: CRITICAL
- All permissions: Mail.Read, Directory.ReadWrite.All, offline_access
- High-risk permissions: Mail.Read, Directory.ReadWrite.All

---

### Unknown Mail App

- Application ID: test-003
- Publisher Verified: False
- Risk Score: 50/100
- Severity: HIGH
- All permissions: Mail.Read
- High-risk permissions: Mail.Read

---

### Email Reader

- Application ID: test-002
- Publisher Verified: True
- Risk Score: 30/100
- Severity: MEDIUM
- All permissions: Mail.Read
- High-risk permissions: Mail.Read

---

### Duplicate Permission App

- Application ID: test-005
- Publisher Verified: True
- Risk Score: 30/100
- Severity: MEDIUM
- All permissions: Mail.Read, Mail.Read, Mail.Read
- High-risk permissions: Mail.Read

---

### Recovery Test App

- Application ID: test-008
- Publisher Verified: True
- Risk Score: 30/100
- Severity: MEDIUM
- All permissions: Mail.Send
- High-risk permissions: Mail.Send

---

## 4. Error Handling

- Line 6: Expecting value: line 1 column 1 (char 0)
- Line 7: 'permissions'

## 5. Recommended Mitigation

- Investigate flagged applications and their publishers.
- Review granted permissions and consent activity.
- Revoke confirmed unauthorized consent grants.
- Restrict unnecessary user consent.
- Monitor suspicious application activity.

## 6. Conclusion

Flagged applications require further investigation. A high risk score does not independently prove malicious activity. This tool uses synthetic logs and custom risk scoring rules.
