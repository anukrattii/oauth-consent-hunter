# Security Finding — Suspicious OAuth Consent Grant

**Finding ID:** OAuth-001  
**Analyst:** Anukrati Vishwakarma  
**Application:** Teams Meeting Assist  
**Application Identifier:** app-002  
**Publisher Status:** Unverified  
**Severity:** Critical  
**Risk Score:** 100/100  
**Environment:** Synthetic Microsoft Entra ID logs

## Finding Description

The OAuth App Hunting Tool identified a suspicious application named Teams Meeting Assist requesting sensitive permissions that exceed the apparent requirements of an ordinary meeting application.

## Observed Permissions

| Permission | Potential impact | Risk points |
|---|---|---:|
| Mail.Read | Exposure of email content | 30 |
| Directory.ReadWrite.All | Unauthorized directory modifications within granted scope | 60 |
| offline_access | Continued authorized access through refresh tokens | 10 |
| Unverified publisher | Uncertainty regarding publisher authenticity | 20 |

Raw risk score: 120  
Final capped risk score: 100/100

## Potential Security Impact

- Exposure of confidential emails.
- Unauthorized changes to directory resources.
- Continued access to protected resources.
- Potential compromise of organizational information.

## Evidence

The finding was identified by analyzing synthetic application consent logs using the Python-based OAuth Hunter tool.

The generated report classified the application as Critical.

## Recommended Action

Investigate the application's legitimacy, verify its consent history, determine the affected users and review granted permissions.

If unauthorized access is confirmed, an authorized administrator should disable the application, revoke unauthorized grants and investigate associated cloud activity.

## Conclusion

The combination of sensitive permissions, persistent access and an unverified publisher makes this application a high-priority investigation candidate.

This is a simulated security finding, not evidence of an actual compromise.