from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Persistence/persistence_hidden_local_account_sysmon.evtx")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = 0

with Evtx(str(path)) as log:
    for record in log.records():
        total += 1
        root = ET.fromstring(record.xml())
        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        fields = {
            d.get("Name"): d.text or ""
            for d in root.findall("e:EventData/e:Data", ns)
        }

        target = fields.get("TargetObject", "").lower()

        if (
            event_id == "13"
            and fields.get("EventType") == "SetValue"
            and "\\sam\\" in target
            and "\\users\\names\\" in target
        ):
            matches += 1
            print("MATCH FOUND")
            print("Event ID:", event_id)
            print("Image:", fields.get("Image"))
            print("TargetObject:", fields.get("TargetObject"))
            print("Details:", fields.get("Details"))

print("\nRule 9 Dataset Test")
print("Total records inspected:", total)
print("Matching records:", matches)
print("Result:", "PASS" if matches > 0 else "FAIL")
