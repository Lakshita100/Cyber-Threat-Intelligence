# Feodo Tracker Collector

Owner: Member 1
Status: active

## Description
This collector fetches, parses, and normalizes botnet Command & Control (C2) IP indicators from the official Abuse.ch Feodo Tracker JSON feed (`https://feodotracker.abuse.ch/downloads/ipblocklist.json`).

Emitted events adhere to the standard `ObservationEvent` schema with defanged IPv4/IPv6 and domain indicators.