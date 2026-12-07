from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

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
        computer = root.findtext("e:System/e:Computer", namespaces=ns)

        fields = {
            item.get("Name"): item.text
            for item in root.findall("e:EventData/e:Data", ns)
        }

        events.append({
            "event_id": event_id,
            "computer": computer,
            "image": (fields.get("Image") or "").lower(),
            "parent_image": (fields.get("ParentImage") or "").lower(),
            "command_line": (fields.get("CommandLine") or "").lower(),
            "target_filename": (fields.get("TargetFilename") or "").lower(),
        })

tests = {
    "remote_mshta_execution": lambda e:
        e["event_id"] == "1"
        and e["image"].endswith("\\mshta.exe")
        and ("http://" in e["command_line"] or "https://" in e["command_line"]),

    "mshta_network_connection": lambda e:
        e["event_id"] == "3"
        and e["image"].endswith("\\mshta.exe"),

    "mshta_schtasks_creation": lambda e:
        e["event_id"] == "1"
        and e["image"].endswith("\\schtasks.exe")
        and e["parent_image"].endswith("\\mshta.exe")
        and "/create" in e["command_line"],

    "windows_scheduled_task_file_creation": lambda e:
        e["event_id"] == "11"
        and "\\system32\\tasks\\" in e["target_filename"],
}

print("Dataset events:", len(events))
print("\nComponent rule test results:\n")

all_pass = True

for name, condition in tests.items():
    matches = [event for event in events if condition(event)]
    passed = len(matches) > 0
    all_pass = all_pass and passed

    print(name)
    print("  Matches:", len(matches))
    print("  Result:", "PASS" if passed else "FAIL")

    for match in matches:
        print("  Event ID:", match["event_id"])
        print("  Image:", match["image"])
        print("  Target:", match["target_filename"])
        print("  Command:", match["command_line"])

print("\nOverall component test:", "PASS" if all_pass else "FAIL")
