# OAuth Hunter

### A Python-Based Malicious Consent Grant Detection Tool

Developed by Anukrati Vishwakarma  
GraySentinel Cyber Defence Research Program (CDRP) — Blue Team

## Overview

OAuth Hunter is a defensive cybersecurity tool designed to identify suspicious Open Authorization (OAuth) application consent records in synthetic Microsoft Entra ID logs.

It analyzes sensitive permissions, evaluates publisher verification and generates a structured investigation report.

## Features

- Synthetic JavaScript Object Notation Lines (JSONL) parsing
- High-risk permission detection
- Custom numerical risk scoring
- Publisher verification analysis
- Duplicate permission prevention
- Malformed record handling
- Automatic Markdown report generation
- Risk-based sorting of findings

## Technology Stack

- Python 3
- JSON and JSONL
- Markdown
- Visual Studio Code

No external Python packages are required.

## How to Run

Open a terminal inside the project folder and execute:

```bash
python oauth_hunter.py
```

The program reads sample_logs.jsonl and automatically generates report.md.

## Expected Sample Results

| Application | Risk score | Severity |
|---|---:|---|
| Teams Meeting Assist | 100/100 | Critical |
| Document Sync | 90/100 | Critical |
| Mail Archive | 30/100 | Medium |
| Calendar Helper | 0/100 | Not flagged |

The original demonstration dataset contains four valid records and two intentionally malformed or incomplete records.

## Risk Classification

- 80–100: Critical
- 50–79: High
- 1–49: Medium
- 0: Not flagged

## Testing

The tool was designed to be tested against eight synthetic scenarios, including ordinary permissions, excessive permissions, unverified publishers, duplicate permissions, malformed records and recovery after errors.

Individual test outcomes are documented in test_results.md.

## Limitations

This tool uses simplified synthetic logs and custom scoring rules. It is an educational proof of concept, not a production-ready detection system.

Flagged applications require further investigation.

## Ethical Use

This project is intended exclusively for authorized defensive cybersecurity research and educational purposes.