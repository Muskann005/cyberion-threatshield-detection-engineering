from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Lateral Movement/LM_Remote_Service01_5145_svcctl.evtx")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = []

with Evtx(str(path)) as log:
    for record in log.records():
        total += 1
        root = ET.fromstring(record.xml())
        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        fields = {
            d.get("Name"): d.text
            for d in root.findall("e:EventData/e:Data", ns)
        }

        if (
            event_id == "5145"
            and (fields.get("ShareName") or "").endswith("\\IPC$")
            and fields.get("RelativeTargetName", "").lower() == "svcctl"
        ):
            matches.append(fields)

print("Total records inspected:", total)
print("Matching records:", len(matches))
print("Result:", "PASS" if matches else "FAIL")

for item in matches:
    print("\nAccount:", item.get("SubjectDomainName"), "\\", item.get("SubjectUserName"))
    print("Source IP:", item.get("IpAddress"))
    print("Share:", item.get("ShareName"))
    print("Target:", item.get("RelativeTargetName"))
    print("Access mask:", item.get("AccessMask"))
