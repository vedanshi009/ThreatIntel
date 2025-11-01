"""
Threat Intel Agent - Domain Risk Analyzer
-----------------------------------------
We'll use VirusTotal's public API to analyze if a domain is safe or malicious.
"""

import requests
import matplotlib.pyplot as plt

API_KEY = "your_api_key_here"

print("🔐 Threat Intel Agent - Domain Checker")
domain = input("Enter a domain to check: ")

# TODO 1: Define the API URL and headers
# url = ...
# headers = ...

# TODO 2: Send a request to VirusTotal API
# response = ...

# TODO 3: Extract data if the response is successful
# if response.status_code == 200:
#     data = ...
#     # Extract stats and apply logic
# else:
#     print("Error fetching data.")
