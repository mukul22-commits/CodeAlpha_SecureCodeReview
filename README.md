\# 🔒 CodeAlpha Secure Coding Review



!\[Python](https://img.shields.io/badge/Python-3.12-blue)

!\[Flask](https://img.shields.io/badge/Flask-3.0-black)

!\[Bandit](https://img.shields.io/badge/Bandit-Static%20Analysis-green)

!\[Status](https://img.shields.io/badge/Project-Completed-brightgreen)



\---



\## 📌 Overview



This project demonstrates a complete secure code review of a deliberately vulnerable Flask web application.



The review identifies security vulnerabilities, explains their impact, and provides a remediated implementation.



\---



\## Objectives



\- Identify common web application vulnerabilities

\- Perform static code analysis using Bandit

\- Apply secure coding practices

\- Validate remediation



\---



\## Vulnerabilities Reviewed



\- SQL Injection (CWE-89)

\- Cross-Site Scripting (CWE-79)

\- Hardcoded Credentials (CWE-798)

\- Weak Password Hashing (CWE-327)

\- Insecure Deserialization (CWE-502)

\- Path Traversal (CWE-22)

\- Command Injection (CWE-78)

\- Flask Debug Exposure



\---



\## Technology Stack



\- Python

\- Flask

\- SQLite

\- Bandit



\---



\## Project Structure



```text

CodeAlpha\_SecureCodingReview/



database/

reports/

screenshots/



fixed\_app.py

vulnerable\_app.py

README.md

SECURITY.md

LICENSE

requirements.txt

```



\---



\## Reports



\- Security Review Report

\- Bandit Vulnerable Report

\- Bandit Fixed Report



\---



\## Learning Outcomes



\- Secure Coding

\- Static Analysis

\- Flask Security

\- Input Validation

\- Secure Authentication

\- SQL Injection Prevention



\---



\## Disclaimer



The vulnerable application is provided only for educational purposes and must never be deployed.

