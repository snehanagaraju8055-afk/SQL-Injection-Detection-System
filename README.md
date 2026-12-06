# SQL Injection Detection System

## Project Overview
This project is a security-based login system developed using Python and Flask. It helps protect user login data through input validation, capability code verification, AES-256 encryption and password hashing.

## Technologies Used
- Python
- Flask
- SQLite
- AES-256-GCM Encryption
- Werkzeug Password Hashing
- HTML

## Features
- Secure login system
- AES-256 encryption for usernames
- Password hashing
- Capability code verification
- Input length validation
- Basic suspicious input detection
- Login access control

## Demo Login Details
- Username: student
- Password: demo123
- Capability Code: CLOUD2026

## How to Run
1. Install Python.
2. Install required packages:
   pip install flask cryptography werkzeug
3. Run the application:
   python app.py
4. Open the browser.
5. Visit http://127.0.0.1:5000

## Security Note
This is an educational demonstration project. The suspicious input filter is basic and is not a complete SQL injection defense. Production deployment requires additional security controls.