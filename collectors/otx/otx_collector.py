import requests
import json

API_KEY = "54d45e3a52049e6a8dd1a3a832daa4c04f21fd183ec8c81f379e06ccd98942ea"

headers = {
    "X-OTX-API-KEY": API_KEY
}

url = "https://otx.alienvault.com/api/v1/pulses/subscribed"

response = requests.get(url, headers=headers)

data = response.json()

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