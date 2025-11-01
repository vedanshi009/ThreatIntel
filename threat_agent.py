"""
Threat Intel Agent - Domain Risk Analyzer
Description:
    This Python script uses the VirusTotal API to check whether a given domain
    appears to be safe or malicious. It retrieves real threat intelligence data,
    calculates a simple risk score, and visualizes the results.

"""

# --- Import necessary libraries ---
import requests                    # For making API calls to VirusTotal
import matplotlib.pyplot as plt     # For visualizing threat analysis results

# --- Your personal VirusTotal API key ---
API_KEY = "your_api_key_here"

print("🔐 Threat Intel Agent - Domain Checker")
domain = input("Enter a domain to check: ")

# --- Define API endpoint and headers ---
url = f"https://www.virustotal.com/api/v3/domains/{domain}"
headers = {"x-apikey": API_KEY}

print("\n🔎 Checking VirusTotal database...")

# --- Send GET request to VirusTotal ---
response = requests.get(url, headers=headers)

# --- Process response if successful ---
if response.status_code == 200:
    # Parse the JSON data
    data = response.json()["data"]["attributes"]

    # Extract relevant analysis statistics
    stats = data.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    harmless = stats.get("harmless", 0)
    suspicious = stats.get("suspicious", 0)

    # --- Step 1: Apply simple risk-based logic ---
    # Basic interpretation based on the number of malicious detections
    if malicious > 5:
        verdict = "⚠️ High Risk"
    elif malicious > 2:
        verdict = "🟠 Medium Risk"
    else:
        verdict = "✅ Safe"

    # --- Step 2: Compute an overall composite risk score ---
    # Weighted formula combining different threat signals
    score = malicious * 2 + suspicious * 1.5 - harmless * 0.1

    if score > 15:
        level = "🔥 Critical"
    elif score > 7:
        level = "⚠️ High"
    elif score > 3:
        level = "🟠 Medium"
    else:
        level = "🟢 Low"

    # --- Step 3: Print results in a clean, readable format ---
    print(f"\n📊 Threat Intelligence Summary for: {domain}")
    print(f"Malicious: {malicious} | Suspicious: {suspicious} | Harmless: {harmless}")
    print(f"📈 Composite Score: {round(score,1)} → {level}")
    print(f"🤖 Verdict: {verdict}")
    print(f"🧠 Summary: Based on {malicious + suspicious + harmless} detections, "
          f"this domain appears to pose a {level.lower()} risk level.\n")

    # --- Step 4: Visualize results using a simple bar chart ---
    plt.bar(
        ["Malicious", "Suspicious", "Harmless"],
        [malicious, suspicious, harmless],
        color=["red", "orange", "green"]
    )
    plt.title(f"Threat Statistics for {domain}")
    plt.ylabel("Number of Reports")
    plt.show()

# --- Handle errors (e.g., invalid key, API limit, or network issue) ---
else:
    print(f"❌ Error fetching data. Status Code: {response.status_code}")
    print("Please check your API key, domain spelling, or internet connection.")
