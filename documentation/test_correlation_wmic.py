from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET
from datetime import datetime

path = Path(
    "datasets/EVTX-ATTACK-SAMPLES/Execution/"
    "exec_wmic_xsl_internet_sysmon_3_1_11.evtx"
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

        image = (fields.get("Image") or "").lower()
        parent_image = (fields.get("ParentImage") or "").lower()

        event = {
            "computer": computer,
            "timestamp": timestamp,
            "process_guid": fields.get("ProcessGuid"),
            "parent_guid": fields.get("ParentProcessGuid"),
        }

        if (
            event_id == "1"
            and image.endswith("\\wmic.exe")
            and "http" in (fields.get("CommandLine") or "").lower()
        ):
            events.append({**event, "type": "WMIC remote XSL execution"})

        elif (
            event_id == "11"
            and image.endswith("\\wmic.exe")
            and ".xsl" in (fields.get("TargetFilename") or "").lower()
        ):
            events.append({**event, "type": "XSL file creation"})

        elif (
            event_id == "3"
            and image.endswith("\\wmic.exe")
        ):
            events.append({**event, "type": "WMIC network connection"})

        elif (
            event_id == "1"
            and parent_image.endswith("\\wmic.exe")
        ):
            events.append({**event, "type": "WMIC child process"})

events.sort(key=lambda item: item["timestamp"])

print("Candidate events:", len(events))

for event in events:
    print(
        event["timestamp"],
        "|", event["type"],
        "| Process GUID:", event["process_guid"],
        "| Parent GUID:", event["parent_guid"]
    )

wmic_events = [
    event for event in events
    if event["type"] == "WMIC remote XSL execution"
]

correlation_pass = False

for wmic in wmic_events:
    computer = wmic["computer"]
    guid = wmic["process_guid"]
    start = wmic["timestamp"]

    if not guid:
        continue

    related = [
        event for event in events
        if event["computer"] == computer
        and event["timestamp"] >= start
        and (event["timestamp"] - start).total_seconds() <= 60
    ]

    xsl_events = [
        event for event in related
        if event["type"] == "XSL file creation"
        and event["process_guid"] == guid
    ]

    if not xsl_events:
        continue

    xsl = min(xsl_events, key=lambda item: item["timestamp"])

    network_events = [
        event for event in related
        if event["type"] == "WMIC network connection"
        and event["process_guid"] == guid
        and event["timestamp"] > xsl["timestamp"]
    ]

    if not network_events:
        continue

    network = min(network_events, key=lambda item: item["timestamp"])

    child_events = [
        event for event in related
        if event["type"] == "WMIC child process"
        and event["parent_guid"] == guid
        and event["timestamp"] > network["timestamp"]
    ]

    if not child_events:
        continue

    child = min(child_events, key=lambda item: item["timestamp"])

    sequence = [wmic, xsl, network, child]
    elapsed = (child["timestamp"] - start).total_seconds()

    if elapsed <= 60:
        correlation_pass = True

        print("\nOrdered WMIC correlation sequence found:")
        for number, event in enumerate(sequence, start=1):
            print(
                number,
                event["timestamp"],
                "|",
                event["type"]
            )

        print("Computer:", computer)
        print("WMIC Process GUID:", guid)
        print("Child ParentProcessGuid:", child["parent_guid"])
        print("Total sequence duration:", round(elapsed, 3), "seconds")
        print("Order verification: PASS")
        print("Process GUID verification: PASS")
        print("60-second window verification: PASS")
        break

print(
    "\nOrdered WMIC correlation result:",
    "PASS" if correlation_pass else "FAIL"
)
