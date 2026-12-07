from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET
from datetime import datetime

path = Path(
    "datasets/EVTX-ATTACK-SAMPLES/Execution/"
    "exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx"
)

ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
events = []

with Evtx(str(path)) as log:
    for record in log.records():
        root = ET.fromstring(record.xml())

        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        timestamp_node = root.find("e:System/e:TimeCreated", ns)
        computer = root.findtext("e:System/e:Computer", namespaces=ns)

        if timestamp_node is None:
            continue

        fields = {
            item.get("Name"): item.text
            for item in root.findall("e:EventData/e:Data", ns)
        }

        timestamp = datetime.fromisoformat(
            timestamp_node.get("SystemTime").replace("Z", "+00:00")
        )

        events.append({
            "event_id": event_id,
            "timestamp": timestamp,
            "computer": computer,
            "image": fields.get("Image"),
            "parent_image": fields.get("ParentImage"),
            "command_line": fields.get("CommandLine"),
            "process_guid": fields.get("ProcessGuid"),
            "parent_guid": fields.get("ParentProcessGuid"),
            "target_filename": fields.get("TargetFilename"),
            "destination_ip": fields.get("DestinationIp"),
            "destination_port": fields.get("DestinationPort"),
            "user": fields.get("User"),
        })

events.sort(key=lambda item: item["timestamp"])

print("Total events:", len(events))
print("\nChronological event details:\n")

for event in events:
    print("=" * 75)
    print("Time:", event["timestamp"])
    print("Event ID:", event["event_id"])
    print("Computer:", event["computer"])
    print("Image:", event["image"])
    print("Parent Image:", event["parent_image"])
    print("Command Line:", event["command_line"])
    print("Process GUID:", event["process_guid"])
    print("Parent Process GUID:", event["parent_guid"])
    print("Target Filename:", event["target_filename"])
    print("Destination:", event["destination_ip"], event["destination_port"])
    print("User:", event["user"])
