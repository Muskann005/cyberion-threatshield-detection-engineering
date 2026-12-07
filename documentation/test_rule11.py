from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Defense Evasion/de_PsScriptBlockLogging_disabled_sysmon12_13.evtx")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = []

with Evtx(str(path)) as log:
    for record in log.records():
        total += 1
        root = ET.fromstring(record.xml())
        fields = {d.get("Name"): d.text for d in root.findall("e:EventData/e:Data", ns)}

        target = fields.get("TargetObject", "")
        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        event_type = fields.get("EventType")
        details = fields.get("Details", "")

        if (
            "\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging" in target
            and (
                (event_id == "13" and event_type == "SetValue" and details == "DWORD (0x00000000)")
                or (event_id == "12" and event_type == "DeleteValue")
            )
        ):
            matches.append((event_id, fields))

print("Total records inspected:", total)
print("Matching records:", len(matches))
print("Result:", "PASS" if matches else "FAIL")

for event_id, fields in matches:
    print("\nEvent ID:", event_id)
    print("Image:", fields.get("Image"))
    print("Event type:", fields.get("EventType"))
    print("TargetObject:", fields.get("TargetObject"))
    print("Details:", fields.get("Details", "N/A"))
