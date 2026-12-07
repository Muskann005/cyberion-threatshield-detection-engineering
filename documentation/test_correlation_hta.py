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
            "image": (fields.get("Image") or "").lower(),
            "parent_image": (fields.get("ParentImage") or "").lower(),
            "command_line": fields.get("CommandLine") or "",
            "process_guid": fields.get("ProcessGuid"),
            "parent_guid": fields.get("ParentProcessGuid"),
            "target_filename": fields.get("TargetFilename") or "",
            "destination_ip": fields.get("DestinationIp"),
            "destination_port": fields.get("DestinationPort"),
        })

events.sort(key=lambda item: item["timestamp"])

mshta_events = [
    event for event in events
    if event["event_id"] == "1"
    and event["image"].endswith("\\mshta.exe")
    and "https://" in event["command_line"].lower()
]

correlation_pass = False

for mshta in mshta_events:
    guid = mshta["process_guid"]
    computer = mshta["computer"]
    start = mshta["timestamp"]

    if not guid:
        continue

    related = [
        event for event in events
        if event["computer"] == computer
        and event["timestamp"] >= start
        and (event["timestamp"] - start).total_seconds() <= 60
    ]

    network_events = [
        event for event in related
        if event["event_id"] == "3"
        and event["image"].endswith("\\mshta.exe")
        and event["process_guid"] == guid
        and event["timestamp"] > start
    ]

    if not network_events:
        continue

    network = min(network_events, key=lambda item: item["timestamp"])

    task_events = [
        event for event in related
        if event["event_id"] == "1"
        and event["image"].endswith("\\schtasks.exe")
        and event["parent_guid"] == guid
        and "/create" in event["command_line"].lower()
        and "msoffice_" in event["command_line"].lower()
        and event["timestamp"] > network["timestamp"]
    ]

    if not task_events:
        continue

    task = min(task_events, key=lambda item: item["timestamp"])

    task_file_events = [
        event for event in related
        if event["event_id"] == "11"
        and event["target_filename"].lower().endswith("\\tasks\\msoffice_")
        and event["timestamp"] > task["timestamp"]
        and (event["timestamp"] - task["timestamp"]).total_seconds() <= 10
    ]

    if not task_file_events:
        continue

    task_file = min(task_file_events, key=lambda item: item["timestamp"])

    sequence = [mshta, network, task, task_file]
    elapsed = (task_file["timestamp"] - start).total_seconds()

    if elapsed <= 60:
        correlation_pass = True

        print("Ordered HTA persistence correlation sequence found:")
        for number, event in enumerate(sequence, start=1):
            if event is mshta:
                label = "Remote MSHTA execution"
            elif event is network:
                label = "MSHTA network connection"
            elif event is task:
                label = "SCHTASKS scheduled-task creation"
            else:
                label = "Scheduled-task file creation"

            print(number, event["timestamp"], "|", label)

        print("\nComputer:", computer)
        print("MSHTA Process GUID:", guid)
        print("SCHTASKS ParentProcessGuid:", task["parent_guid"])
        print("Scheduled task:", "MSOFFICE_")
        print("Total sequence duration:", round(elapsed, 3), "seconds")
        print("Chronological order: PASS")
        print("MSHTA process relationship: PASS")
        print("Scheduled-task file correlation: PASS")
        print("60-second window: PASS")
        break

print("\nHTA correlation result:", "PASS" if correlation_pass else "FAIL")
