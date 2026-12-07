from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = []

with Evtx(str(path)) as log:
    for record in log.records():
        total += 1
        root = ET.fromstring(record.xml())
        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        fields = {d.get("Name"): d.text for d in root.findall("e:EventData/e:Data", ns)}

        image = fields.get("Image", "").lower()
        command = fields.get("CommandLine", "").lower()

        if (
            event_id == "1"
            and image.endswith("\\schtasks.exe")
            and all(term in command for term in ["/create", "/tr", "mshta.exe", "http"])
        ):
            matches.append(fields)

print("Total records inspected:", total)
print("Matching records:", len(matches))
print("Result:", "PASS" if matches else "FAIL")

for item in matches:
    print("\nImage:", item.get("Image"))
    print("CommandLine:", item.get("CommandLine"))
    print("User:", item.get("User"))
