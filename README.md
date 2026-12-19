# Sentinel - Intelligent Security Log Analyzer

A Python-based cybersecurity project for analyzing Linux SSH authentication logs and identifying suspicious login activity.

## Features
- Failed and successful login detection
- Suspicious IP address identification
- Configurable detection threshold
- Flask-based security dashboard
- Authentication activity visualization
- Log file upload
- Downloadable security reports
- Automated unit tests

## Technology
- Python 3
- Flask
- HTML and CSS
- Regular Expressions
- Linux Authentication Logs

## Installation
1. Clone the repository.
2. Create a Python virtual environment.
3. Install dependencies using requirements.txt.

## Run the Application
Run: python app.py

Open: http://127.0.0.1:5000

## Run Log Analysis
Run: python analyzer.py

Custom threshold: python analyzer.py --threshold 2

## Run Tests
python -m unittest discover -s tests -v

## Detection Method
The application uses rule-based detection. An IP address is flagged when its failed login attempts reach the configured threshold.

## Limitations
This is an educational prototype. Alerts require further investigation and do not prove malicious activity. Included sample IP addresses and log entries are fictional.

## Project Status
Version 1.0 - Initial working prototype.
