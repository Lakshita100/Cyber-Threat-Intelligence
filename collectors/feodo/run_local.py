import json
import sys
from pathlib import Path

import requests

# Ensure project root is in sys.path
root_dir = Path(__file__).resolve().parent.parent.parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

from collectors.feodo.collector import FeodoCollector  # noqa: E402
from collectors.feodo.config import FeodoSettings  # noqa: E402


def main():
    print("Initializing Feodo Tracker Scraper...")
    settings = FeodoSettings()
    collector = FeodoCollector(settings)
    print(f"Fetching feed from {settings.feed_url}...")
    try:
        events = collector.collect()
        print(f"Successfully collected {len(events)} observation events.")
        if events:
            print("\nSample Observation Event:")
            print(json.dumps(events[0].model_dump(mode="json"), indent=2))
    except (requests.exceptions.RequestException, ValueError, TypeError) as e:
        print(f"Error during collection: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()