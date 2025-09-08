import streamlit as st, json
from scripts import idor, crypto, misconfig

st.title("Juice Shop Vulnerability Scanner")

base_url = st.text_input("Base URL", "http://localhost:3000")
email = st.text_input("Email")
password = st.text_input("Password", type="password")
max_id = st.number_input("Max Basket ID to check", min_value=1, value=10)

if st.button("Run Scan"):
    st.write("Running...")
    results = {}
    results['IDOR'] = idor.check(base_url, email, password, max_id)
    results['Cryptographic'] = crypto.check(base_url, email, password)
    results['Misconfiguration'] = misconfig.check(base_url)

    st.json(results)
    st.download_button("Download JSON", data=json.dumps(results, indent=2), file_name="report.json")
