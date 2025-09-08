# -*- coding: utf-8 -*-
"""
Created on Sat Sep  6 06:51:08 2025

@author: msani
"""

# decode_jwt.py
import sys, base64, json

def b64d(seg):
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg.encode()).decode()

if len(sys.argv) < 2:
    print("Usage: python decode_jwt.py <JWT>")
    sys.exit(1)

token = sys.argv[1]
parts = token.split(".")
if len(parts) < 2:
    print("Not a JWT")
    sys.exit(1)

try:
    header = json.loads(b64d(parts[0]))
    payload = json.loads(b64d(parts[1]))
    print("=== HEADER ===")
    print(json.dumps(header, indent=2))
    print("=== PAYLOAD ===")
    print(json.dumps(payload, indent=2))
except Exception as e:
    print("Decode error:", e)
