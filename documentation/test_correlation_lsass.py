
from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET
from datetime import datetime

path = Path(
    "datasets/EVTX-ATTACK-SAMPLES/Credential Access/"
    "sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx"
)

ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

events = []

with Evtx(str(path)) as log:
    for record in log.records():
        root = ET.fromstring(record.xml())

        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        timestamp = root.find("e:System/e:TimeCreated", ns)
        computer = root.findtext("e:System/e:Computer", namespaces=ns)

        if event_id != "10" or timestamp is None:
            continue

        fields = {
            item.get("Name"): item.text
            for item in root.findall("e:EventData/e:Data", ns)
        }

        source = (fields.get("SourceImage") or "").lower()
        target = (fields.get("TargetImage") or "").lower()
        access = (fields.get("GrantedAccess") or "").lower()

        if (
            target.endswith("\\lsass.exe")
            and source.endswith(("\\procdump.exe", "\\procdump64.exe"))
            and access == "0x001fffff"
        ):
            events.append({
                "computer": computer,
                "target": target,
                "timestamp": datetime.fromisoformat(
                    timestamp.get("SystemTime").replace("Z", "+00:00")
                ),
                "source": source
            })

print("Matching LSASS access events:", len(events))

groups = {}

for event in events:
    key = (event["computer"], event["target"])
    groups.setdefault(key, []).append(event)

correlation_pass = False

for key, group in groups.items():
    group.sort(key=lambda item: item["timestamp"])

    for index, first in enumerate(group):
        count = sum(
            1 for item in group[index:]
            if (item["timestamp"] - first["timestamp"]).total_seconds() <= 60
        )

        if count >= 2:
            correlation_pass = True
            print("\nGroup:", key)
            print("Events within 60 seconds:", count)
            print("First event:", first["timestamp"])
            print("Last event:", group[index + count - 1]["timestamp"])

print("\nCorrelation result:", "PASS" if correlation_pass else "FAIL")
