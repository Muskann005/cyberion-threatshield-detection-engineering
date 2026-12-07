from pathlib import Path
from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET

DATASET = Path("datasets/EVTX-ATTACK-SAMPLES/Execution/exec_wmic_xsl_internet_sysmon_3_1_11.evtx")

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

EXPECTED_PARENT_GUID = "{365abb72-cf01-5ce6-0000-00105da50c00}"
matches = []

with Evtx(str(DATASET)) as log:
    for record in log.records():
        root = ET.fromstring(record.xml())
        event_id = root.findtext("./e:System/e:EventID", namespaces=NS)

        if event_id != "1":
            continue

        fields = {
            item.get("Name"): item.text
            for item in root.findall("./e:EventData/e:Data", NS)
        }

        parent_image = (fields.get("ParentImage") or "").lower()
        image = (fields.get("Image") or "").lower()

        if parent_image.endswith("\\wmic.exe") and image.endswith("\\cmd.exe"):
            matches.append(fields)

print("Matching WMIC child-process events:", len(matches))

for event in matches:
    print("\nChild image:", event.get("Image"))
    print("Parent image:", event.get("ParentImage"))
    print("Child ProcessGuid:", event.get("ProcessGuid"))
    print("Parent ProcessGuid:", event.get("ParentProcessGuid"))
    print("Parent GUID verification:", "PASS" if event.get("ParentProcessGuid") == EXPECTED_PARENT_GUID else "CHECK")

print("\nChild-process detection test:", "PASS" if len(matches) == 1 else "CHECK")
