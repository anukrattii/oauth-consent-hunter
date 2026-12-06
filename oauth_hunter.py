import json
from datetime import datetime

print("Welcome to OAuth Consent Hunter")

risk_weights = {
    "Mail.Read": 30,
    "Mail.ReadWrite": 40,
    "Mail.Send": 30,
    "Directory.ReadWrite.All": 60,
    "Files.ReadWrite.All": 40,
    "Files.Read.All": 30,
    "RoleManagement.ReadWrite.Directory": 60
}

valid_records = 0
skipped_records = 0
flagged_apps = 0

findings = []
errors = []

try:
    with open("sample_logs.jsonl", "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                app = json.loads(line)

                app_name = app["app_name"]
                permissions = app["permissions"]
                publisher_verified = app["publisher_verified"]

                if not isinstance(app_name, str):
                    raise ValueError("Invalid application name")

                if not isinstance(permissions, list):
                    raise ValueError("Permissions must be a list")

                if not all(isinstance(p, str) for p in permissions):
                    raise ValueError("Permissions must contain strings")

                if not isinstance(publisher_verified, bool):
                    raise ValueError("Invalid publisher status")

            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:

                warning = f"Line {line_number}: {error}"
                errors.append(warning)

                print("WARNING:", warning)

                skipped_records += 1
                continue

            valid_records += 1

            suspicious_permissions = []
            risk_score = 0

            for permission in permissions:

                if permission in risk_weights:
                    if permission not in suspicious_permissions:
                        suspicious_permissions.append(permission)
                        risk_score += risk_weights[permission]

            if suspicious_permissions:

                flagged_apps += 1

                if publisher_verified is not True:
                    risk_score += 20

                if "offline_access" in permissions:
                    risk_score += 10

                risk_score = min(risk_score, 100)

                if risk_score >= 80:
                    severity = "CRITICAL"

                elif risk_score >= 50:
                    severity = "HIGH"

                else:
                    severity = "MEDIUM"

                findings.append({
                    "app_name": app_name,
                    "app_id": app.get("app_id", "Unknown"),
                    "publisher_verified": publisher_verified,
                    "permissions": permissions,
                    "high_risk_permissions": suspicious_permissions,
                    "risk_score": risk_score,
                    "severity": severity
                })

            else:
                severity = "NOT FLAGGED"

            print("Application:", app_name)
            print("Publisher Verified:", publisher_verified)
            print("High-risk permissions:", suspicious_permissions)
            print("Risk Score:", risk_score, "/100")
            print("Severity:", severity)
            print("-------------------------")

except OSError as error:
    print("Unable to read input file:", error)
    raise SystemExit(1)

print("\nSCAN SUMMARY")
print("Valid records:", valid_records)
print("Skipped records:", skipped_records)
print("Flagged application records:", flagged_apps)

findings.sort(
    key=lambda app: app["risk_score"],
    reverse=True
)

try:
    with open("report.md", "w", encoding="utf-8") as report:

        report.write("# OAuth App Hunting Report\n\n")

        report.write(
            f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        )

        report.write("**Environment:** Synthetic Microsoft Entra ID logs\n\n")

        report.write("## 1. Scan Summary\n\n")
        report.write(f"- Valid records: {valid_records}\n")
        report.write(f"- Skipped records: {skipped_records}\n")
        report.write(f"- Flagged records: {flagged_apps}\n")
        report.write(f"- Not flagged: {valid_records - flagged_apps}\n\n")

        report.write("## 2. Flagged Applications\n\n")

        report.write("| Application | Publisher Verified | Risk Score | Severity |\n")
        report.write("|---|---|---|---|\n")

        for finding in findings:

            report.write(
                f"| {finding['app_name']} | "
                f"{finding['publisher_verified']} | "
                f"{finding['risk_score']}/100 | "
                f"{finding['severity']} |\n"
            )

        if not findings:
            report.write("\nNo applications matched the detection rules.\n")

        report.write("\n## 3. Detailed Findings\n\n")

        for finding in findings:

            report.write(f"### {finding['app_name']}\n\n")
            report.write(f"- Application ID: {finding['app_id']}\n")
            report.write(f"- Publisher Verified: {finding['publisher_verified']}\n")
            report.write(f"- Risk Score: {finding['risk_score']}/100\n")
            report.write(f"- Severity: {finding['severity']}\n")

            report.write("- All permissions: ")
            report.write(", ".join(finding["permissions"]) + "\n")

            report.write("- High-risk permissions: ")
            report.write(", ".join(finding["high_risk_permissions"]) + "\n\n")

            report.write("---\n\n")

        report.write("## 4. Error Handling\n\n")

        if errors:
            for error in errors:
                report.write(f"- {error}\n")
        else:
            report.write("No malformed records encountered.\n")

        report.write("\n## 5. Recommended Mitigation\n\n")
        report.write("- Investigate flagged applications and their publishers.\n")
        report.write("- Review granted permissions and consent activity.\n")
        report.write("- Revoke confirmed unauthorized consent grants.\n")
        report.write("- Restrict unnecessary user consent.\n")
        report.write("- Monitor suspicious application activity.\n\n")

        report.write("## 6. Conclusion\n\n")
        report.write(
            "Flagged applications require further investigation. "
            "A high risk score does not independently prove malicious activity. "
            "This tool uses synthetic logs and custom risk scoring rules.\n"
        )

    print("\nSUCCESS: Report generated as report.md")

except OSError as error:
    print("Unable to generate report:", error)
    raise SystemExit(1)