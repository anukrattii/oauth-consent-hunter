# OAuth App Hunting — Malicious Consent Grants

**Author:** Anukrati Vishwakarma  
**Program:** GraySentinel Cyber Defence Research Program (CDRP)  
**Track:** Blue Team  
**Date:** 5 December 2026

## 1. Problem Overview

Open Authorization (OAuth) is an authorization framework that allows applications to access protected resources without requiring users to disclose their passwords to those applications.

In Software as a Service (SaaS) environments, attackers can exploit OAuth consent mechanisms by disguising malicious applications as legitimate services.

When users approve unnecessary permissions, unauthorized applications may gain access to emails, documents and organizational information.

Microsoft Entra ID is a cloud-based identity and access management service that supports application authentication, authorization and consent management.

## 2. Research Objective

The objective of this project is to develop a Python-based defensive security tool that identifies suspicious application consent records through permission analysis and publisher verification.

The investigation focuses on cloud identity and application-level security rather than relying exclusively on Internet Protocol (IP) addresses or file hashes.

## 3. Real-World Attack Example

In October 2025, a documented phishing campaign impersonated Microsoft Teams meeting invitations.

The campaign directed potential victims towards an OAuth consent prompt for an unverified application named Please Confirm Attendance – Meeting Request.

The application requested profile access and continued access to authorized data.

This campaign demonstrates how attackers exploit familiar application branding and trusted authorization mechanisms.

The Teams Meeting Assist application used in my project is fictional and represents a separate synthetic simulation of this threat.

## 4. Research Methodology

The tool was developed using Python and synthetic JavaScript Object Notation (JSON) records.

JavaScript Object Notation Lines (JSONL) was selected to allow individual records to be processed independently.

The investigation involved:

- Parsing synthetic application consent logs.
- Comparing permissions against predefined high-risk permission rules.
- Evaluating publisher verification.
- Calculating numerical risk scores.
- Handling malformed records.
- Generating a structured Markdown investigation report.

## 5. Five-Point Threat Hunting Checklist

1. Review application consent events in Microsoft Entra audit logs and identify the consenting users, event outcomes and timestamps.
2. Investigate application identifiers, publisher verification and business legitimacy.
3. Examine excessive permissions, persistent access and unexpected administrator consent.
4. Correlate suspicious grants with application sign-ins, email activity and cloud resource access.
5. Preserve investigation evidence, escalate suspicious findings and revoke confirmed unauthorized consent through authorized administrators.

## 6. Mitigation

Organizations should restrict unnecessary user consent, implement least-privilege access, regularly audit application permissions and educate users about consent phishing.

Publisher verification should be considered alongside permission scope and application behavior.

Password resets and Multi-Factor Authentication (MFA) alone should not be relied upon to remediate illicit application consent.

## 7. Limitations

This project uses synthetic data and custom heuristic risk scores. It does not connect to a live Microsoft Entra environment or independently confirm malicious activity.

Production deployment would require support for actual audit log schemas, consent outcomes, permission types and additional identity telemetry.

## 8. References

- Microsoft Learn: Protect against consent phishing  
https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/protect-against-consent-phishing

- Microsoft Learn: App consent grant investigation  
https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-app-consent

- Microsoft Learn: Detect and remediate illicit consent grants  
https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/detect-and-remediate-illicit-consent-grants

- TechRadar: Fake Microsoft Teams application phishing campaign  
https://www.techradar.com/pro/security/watch-out-this-fake-microsoft-teams-app-is-actually-dangerous-malware-heres-how-to-stay-protected