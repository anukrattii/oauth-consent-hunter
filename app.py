
import streamlit as st
import json
from datetime import datetime

# Page configuration
st.set_page_config(
    page_title="OAuth Consent Hunter",
    page_icon="🛡️",
    layout="wide"
)

# Dashboard heading
st.title("🛡️ OAuth Consent Hunter")
st.subheader("Cloud Identity Threat Detection")
st.caption("Developed by Anukrati Vishwakarma")

st.info(
    "Upload synthetic Microsoft Entra ID logs "
    "to detect suspicious OAuth consent grants. "
    "Do not upload confidential or real organizational logs."
)

# Risk scoring rules
risk_weights = {
    "Mail.Read": 30,
    "Mail.ReadWrite": 40,
    "Mail.Send": 30,
    "Directory.ReadWrite.All": 60,
    "Files.ReadWrite.All": 40,
    "Files.Read.All": 30,
    "RoleManagement.ReadWrite.Directory": 60
}

# File uploader
uploaded_file = st.file_uploader(
    "Upload your JSONL log file",
    type=["jsonl"]
)

# Analyze uploaded file
if uploaded_file is not None:

    if st.button("Run Security Scan"):

        findings = []
        errors = []

        valid_records = 0
        skipped_records = 0

        try:
            content = uploaded_file.getvalue().decode("utf-8-sig")
        except UnicodeDecodeError:
            st.error("Please upload a UTF-8 encoded file.")
            st.stop()

        for line_number, line in enumerate(
            content.splitlines(), start=1
        ):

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
                    raise ValueError("Invalid permissions list")

                if not all(isinstance(p, str) for p in permissions):
                    raise ValueError("Permissions must contain strings")

                if not isinstance(publisher_verified, bool):
                    raise ValueError("Invalid publisher status")

            except (
                json.JSONDecodeError,
                KeyError,
                TypeError,
                ValueError
            ) as error:

                errors.append(f"Line {line_number}: {error}")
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

                if not publisher_verified:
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
                    "Application": app_name,
                    "Application ID": app.get("app_id", "Unknown"),
                    "Publisher Verified": publisher_verified,
                    "High-Risk Permissions": ", ".join(
                        suspicious_permissions
                    ),
                    "Risk Score": risk_score,
                    "Severity": severity
                })

        findings.sort(
            key=lambda app: app["Risk Score"],
            reverse=True
        )

        flagged_apps = len(findings)

        critical_apps = sum(
            app["Severity"] == "CRITICAL"
            for app in findings
        )

        # Dashboard metrics
        st.header("Scan Summary")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Valid Records", valid_records)
        col2.metric("Flagged Records", flagged_apps)
        col3.metric("Critical Risks", critical_apps)
        col4.metric("Skipped Records", skipped_records)

        # Detection results
        st.header("Threat Detection Results")

        if findings:

            st.dataframe(
                findings,
                use_container_width=True
            )

            st.subheader("Risk Score Analysis")

            for finding in findings:

                st.text(
                    f"{finding['Application']} — "
                    f"{finding['Severity']} — "
                    f"{finding['Risk Score']}/100"
                )

                st.progress(finding["Risk Score"] / 100)

        else:
            st.success("No records matched the detection rules.")

        # Error handling
        if errors:

            with st.expander("View skipped records"):

                for error in errors:
                    st.text(error)

        # Generate Markdown report
        report = "# OAuth App Hunting Report\n\n"

        report += f"Generated: {datetime.now()}\n\n"
        report += "Environment: Synthetic Entra ID logs\n\n"

        report += "## Scan Summary\n\n"
        report += f"- Valid records: {valid_records}\n"
        report += f"- Flagged records: {flagged_apps}\n"
        report += f"- Critical records: {critical_apps}\n"
        report += f"- Skipped records: {skipped_records}\n\n"

        report += "## Detailed Findings\n\n"

        for finding in findings:

            for key, value in finding.items():
                report += f"- {key}: {value}\n"

            report += "\n---\n\n"

        report += "## Error Handling\n\n"

        for error in errors:
            report += f"- {error}\n"

        report += "\n## Recommended Mitigation\n\n"
        report += "- Investigate suspicious applications.\n"
        report += "- Review excessive permissions.\n"
        report += "- Revoke confirmed unauthorized grants.\n"
        report += "- Restrict unnecessary user consent.\n"
        report += "- Monitor application activity.\n\n"

        report += (
            "Risk scores are custom indicators for investigation, "
            "not proof of malicious activity."
        )

        st.download_button(
            label="Download Security Report",
            data=report,
            file_name="oauth_security_report.md",
            mime="text/markdown"
        )

        st.caption(
            "Educational Blue Team cybersecurity tool | "
            "GraySentinel Cyber Defence Research Program"
        )
