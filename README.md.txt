# OWASP Juice Shop Penetration Testing Project

## Overview
This project demonstrates penetration testing on OWASP Juice Shop, focusing on Broken Access Control (IDOR/BOLA) vulnerability.  
The goal is to show how an authenticated user can access another user's basket.

---

## Steps Performed
1. Setup Juice Shop using Docker
2. Configured Burp Suite with Chrome & imported CA certificate
3. Identified Basket IDOR vulnerability
4. Automated exploitation using Python script (`idor_test.py`)

---

## Repository Structure
- `README.md` → Project documentation  
- `scripts/idor_test.py` → Python automation script  
- `Result/` → Burp Suite screenshots  
- `Findings/` → Final PPT  
- `report/` → Written report  

---

## Running the Python Script
1. Install dependencies:
   ```bash
   pip install requests
