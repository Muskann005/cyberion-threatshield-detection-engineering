from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Persistence/persistence_startup_UserShellStartup_Folder_Changed_sysmon_13.evtx")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = []

with Evtx(str(path)) as log:
    for record in log.records():
        total += 1
        root = ET.fromstring(record.xml())
        fields = {d.get("Name"): d.text for d in root.findall("e:EventData/e:Data", ns)}

        target = fields.get("TargetObject", "")
        if (
            root.findtext("e:System/e:EventID", namespaces=ns) == "13"
            and fields.get("EventType") == "SetValue"
            and "\\User Shell Folders\\" in target
            and target.lower().endswith("\\startup")
        ):
            matches.append(fields)

print("Total records inspected:", total)
print("Matching records:", len(matches))
print("Result:", "PASS" if matches else "FAIL")

for item in matches:
    print("\nImage:", item.get("Image"))
    print("TargetObject:", item.get("TargetObject"))
    print("Details:", item.get("Details"))
