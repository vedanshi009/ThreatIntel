import requests
import streamlit as st

# 1. TEMPLATE START
# =========================================================

st.title("🛡️ VirusTotal Domain Threat Analyzer")
API_KEY = st.sidebar.text_input("Enter VirusTotal API Key:", type="password")
domain = st.text_input("Enter a domain (e.g., example.com):")

# Only proceed if the user provides an API Key and a domain
if API_KEY and domain:
    st.info(f"🔎 Checking VirusTotal database for: **{domain}**")

    # VirusTotal API v3 endpoint for Domains
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": API_KEY}
    
    # Make the API request
    response = requests.get(url, headers=headers)

    # 2. LIVE CODING STARTS HERE
    # =========================================================
    
    if response.status_code == 200:
        # Load the JSON data
        try:
            data = response.json()["data"]["attributes"]
        except KeyError:
             st.error("Error: Domain report structure not found. Did you enter a valid domain?")
             st.stop()

        # === LIVE CODING: PARSING THREAT STATS ===
        stats = data.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        harmless = stats.get("harmless", 0)
        suspicious = stats.get("suspicious", 0)

        # === LIVE CODING: PARSING REPUTATION & VOTES ===
        reputation = data.get("reputation", 0)
        votes = data.get("total_votes", {"harmless": 0, "malicious": 0})
        categories = list(data.get("categories", {}).values())
        
        # === LIVE CODING: CUSTOM THREAT SCORING LOGIC ===
        
        # 1. Calculate a Composite Score (Weighted)
        score = malicious * 5 + suspicious * 2 + votes["malicious"] - votes["harmless"] * 0.5
        score = round(score, 1)

        # 2. Determine the Final Risk Level
        if score > 15:
            level = "🔥 Critical Risk"
        elif score > 5:
            level = "⚠️ High Risk"
        elif score > 1:
            level = "🟠 Medium Risk"
        else:
            level = "🟢 Low Risk"

        # 3. Streamlit Output & Visualization

        st.header("📊 Analysis Summary")
        
        # Display the main verdict
        st.metric("Composite Threat Score", score, level)

        # Display key metrics in columns
        col1, col2, col3 = st.columns(3)
        col1.metric("Malicious Flags", malicious, delta=f"{votes['malicious']} Malicious Votes")
        col2.metric("Suspicious Flags", suspicious)
        col3.metric("VT Reputation", reputation)

        # Build and display the summary
        summary = f"This domain was flagged by **{malicious}** security engines."
        if categories:
             summary += f" Its primary categories are: **{', '.join(categories)}**."
        
        st.subheader("🤖 Threat Intel Summary")
        st.write(summary)
        
        # Display the bar chart using Streamlit's built-in function
        chart_data = {
            'Category': ["Malicious", "Suspicious", "Harmless"],
            'Count': [malicious, suspicious, harmless]
        }
        st.bar_chart(chart_data, x="Category", y="Count")
        
    # === ERROR HANDLING BLOCK ===
    elif response.status_code == 404:
        st.error(f"❌ Domain '{domain}' not found in VirusTotal's database.")
    elif response.status_code == 401:
        st.error("❌ Authorization Error (401). Please check your API Key.")
    else:
        
        st.error(f"❌ Error fetching data. Status Code: {response.status_code}")