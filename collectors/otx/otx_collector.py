from dotenv import load_dotenv
import os
import requests
import json

# Load .env file
load_dotenv()

# Read API key from .env
API_KEY = os.getenv("OTX_API_KEY")

if not API_KEY:
    raise ValueError("OTX_API_KEY not found in .env")

headers = {
    "X-OTX-API-KEY": API_KEY
}

url = "https://otx.alienvault.com/api/v1/pulses/subscribed"

response = requests.get(url, headers=headers)

print("Status Code:", response.status_code)

data = response.json()

if "results" not in data:
    print("API Response:")
    print(json.dumps(data, indent=4))
    exit()

print("Total Pulses:", len(data["results"]))

all_iocs = []

for pulse in data["results"]:
    for indicator in pulse["indicators"]:

        record = {
            "pulse_name": pulse["name"],
            "indicator": indicator.get("indicator"),
            "type": indicator.get("type"),
            "source": "AlienVault OTX"
        }

        all_iocs.append(record)

print("Total IoCs:", len(all_iocs))

with open("otx_output.json", "w") as f:
    json.dump(all_iocs, f, indent=4)

print("Saved to otx_output.json")