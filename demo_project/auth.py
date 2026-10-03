# demo_project/auth.py
import os

# Flaw: Hardcoded Secret
API_SECRET_KEY = "sk_live_1234567890abcdef1234567890"

def get_token():
    return API_SECRET_KEY
