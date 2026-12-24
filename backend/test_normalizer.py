import json
from pathlib import Path

from app.services.normalizer import normalize_alert

SAMPLES = (
    Path(__file__).resolve().parent.parent
    / "samples"
    / "example-alerts.json"
)


def main():
    documents = json.loads(
        SAMPLES.read_text(encoding="utf-8-sig")
    )

    passed = 0

    for document in documents:
        try:
            alert = normalize_alert(document)

            assert alert["event_id"]
            assert alert["timestamp"]
            assert alert["title"]
            assert alert["agent_name"]
            assert alert["severity"]

            print(f"PASS: {alert['title']}")
            passed += 1

        except Exception as error:
            print(f"FAIL: {error}")

    print(f"\nTests passed: {passed}/{len(documents)}")

    if not documents or passed != len(documents):
        raise SystemExit(1)


if __name__ == "__main__":
    main()