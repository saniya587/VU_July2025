Penetration Testing Tool for OWASP Juice Shop

This project is part of the Network Security Project.
We built a penetration-testing tool in Python that partially automates detection of 3 OWASP Top 10 vulnerabilities against the deliberately insecure OWASP Juice Shop application.

The tool provides automated scanning, generates JSON reports, and is complemented with manual validation using Burp Suite and curl.

---------------------------------------------------------
Team Members
---------------------------------------------------------
- Saniya Machhaliya
- Sadeka Haque
- Zawad Yalmie

Course: Network Security Project
Presentation: 15 mins + 5 mins Q&A

---------------------------------------------------------
Objectives & Scope
---------------------------------------------------------
- Build a penetration-testing tool to detect:
  - A01:2021 – Broken Access Control (IDOR)
  - A02:2021 – Cryptographic Failures
  - A05:2021 – Security Misconfiguration
- Use OWASP Juice Shop as the target application (running in Docker).
- Provide both automated scanning (Python tool) and manual verification (Burp Suite, curl).
- Deliverables:
  - Scoping assessment
  - Penetration testing plan
  - Draft and final reports
  - GitHub repo with tool, README, and dashboard
  - Presentation and e-Poster

---------------------------------------------------------
Tools & Environment
---------------------------------------------------------
- Docker -> runs OWASP Juice Shop locally (http://localhost:3000)
- Burp Suite -> proxy and manual testing (Repeater, Proxy tabs)
- Python 3.13 -> custom scanning tool (tool.py, Streamlit UI app.py)
- Libraries: requests, PyJWT, streamlit
- GitHub -> repo, issues, project board

---------------------------------------------------------
Setup Instructions
---------------------------------------------------------
1. Install Docker
   Download and install Docker Desktop:
   https://www.docker.com/products/docker-desktop/

   Run Juice Shop container:
   docker run --rm -p 3000:3000 --env NODE_ENV=unsafe bkimminich/juice-shop

   --rm -> remove container after stopping
   -p 3000:3000 -> map port 3000
   --env NODE_ENV=unsafe -> enables debug/vulnerable mode

   Juice Shop now runs at: http://localhost:3000

2. Setup Python Environment
   python -m venv venv
   venv\Scripts\activate   (Windows)
   source venv/bin/activate (Linux/Mac)
   pip install -r requirements.txt

3. Run the Tool
   python tool.py --base-url http://localhost:3000 --email test1@gmail.com --password test@1234 --max-id 12 --out report.json

   Arguments explained:
   --base-url -> target app (Juice Shop)
   --email & --password -> test account credentials
   --max-id -> how many basket IDs to check (for IDOR)
   --out -> file to save JSON report

4. Run Streamlit UI (Optional)
   streamlit run app.py

---------------------------------------------------------
Vulnerabilities Tested
---------------------------------------------------------

1. A01: Broken Access Control (IDOR)
   Automated Test:
   - Logs in with test account -> gets JWT token
   - Decodes token to find current userId
   - Enumerates /rest/basket/{id} for IDs 1..N
   - If basket belongs to another user, reports IDOR

   Example JSON result:
   "IDOR": [
     { "basket_id": 1, "userId": 1 },
     { "basket_id": 2, "userId": 2 },
     { "basket_id": 4, "userId": 11 }
   ]

   Manual Verification with Burp Suite:
   1. Log in as test user, add item to basket
   2. In Burp -> Proxy HTTP history -> find GET /rest/basket/6
   3. Send to Repeater -> change /6 -> /1 -> Send
   4. Response shows basket of another user

2. A02: Cryptographic Failures
   Automated Test:
   - Detects if site uses HTTP instead of HTTPS
   - Checks homepage headers for Strict-Transport-Security
   - Logs in and captures JWT:
     - Decodes token
     - Checks for exp (expiration claim)
     - Checks alg algorithm
   - Parses Set-Cookie headers for Secure and HttpOnly

   Example JSON result:
   "Cryptographic": [
     "No TLS: using HTTP instead of HTTPS",
     "Missing HSTS header",
     "JWT missing expiration (exp) claim"
   ]

   Manual Verification with curl:
   curl -I http://localhost:3000
   (No Strict-Transport-Security header found)

   Decode JWT:
   python decode_jwt.py "eyJhbGciOiJSUzI1NiIs..."

   Payload:
   {
     "id": 23,
     "email": "test1@gmail.com",
     "role": "customer"
   }
   (No exp field found)

3. A05: Security Misconfiguration
   Automated Test:
   - Checks for missing security headers (CSP, Referrer-Policy)
   - Probes sensitive paths: /robots.txt, /.git/HEAD, /uploads/

   Example JSON result:
   "Misconfiguration": [
     "Missing headers: Content-Security-Policy, Referrer-Policy",
     "Exposed path: /ftp",
     "Exposed path: /uploads",
     "Exposed path: /robots.txt",
     "Exposed path: /.git/HEAD"
   ]

   Manual Verification with curl:
   curl -I http://localhost:3000
   (Missing CSP, Referrer-Policy)

   curl -i http://localhost:3000/.git/HEAD
   (ref: refs/heads/master revealed)

   curl -i http://localhost:3000/robots.txt
   (Hidden endpoints listed)

---------------------------------------------------------
Findings & Risk Assessment
---------------------------------------------------------
Vulnerability     Impact                 Likelihood   Severity   Remediation
IDOR (A01)        High (data leakage)    High         Critical   Enforce server-side ownership checks
Crypto (A02)      High (credentials)     High         Critical   Use HTTPS, enable HSTS, add exp to JWT
Misconfig (A05)   Medium–High            Medium       High       Add CSP/Referrer headers, block .git

---------------------------------------------------------
Proposed Remediations
---------------------------------------------------------
- Broken Access Control (IDOR): check basketId ownership server-side
- Cryptographic Failures: use HTTPS, enable HSTS, add exp to JWT, secure cookies
- Security Misconfiguration: add security headers, block .git, secure uploads

---------------------------------------------------------
Repository Contents
---------------------------------------------------------
tool.py              (Orchestrator)
app.py               (Streamlit UI)
scripts/idor.py
scripts/crypto.py
scripts/misconfig.py
decode_jwt.py        (Helper script)
requirements.txt
README.md
report.json          (Sample output)
screenshots/         (Evidence screenshots)

---------------------------------------------------------
GitHub Dashboard
---------------------------------------------------------
- Issues created for each Week (Setup, IDOR, Crypto, Misconfig, Reports, Presentation)
- Project Board: To Do -> In Progress -> Done
- Branches: main, idor-module, crypto-module, misconfig-module

---------------------------------------------------------
Conclusion
---------------------------------------------------------
- Built an automated scanner for 3 OWASP Top 10 vulnerabilities
- Confirmed findings with manual verification in Burp and curl
- Provided remediation suggestions
- Documented results in GitHub with reports, README, and poster
