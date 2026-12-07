from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Lateral Movement/LM_Remote_Service02_7045.evtx")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = []

with Evtx(str(path)) as log:
    for record in log.records():
        total += 1
        root = ET.fromstring(record.xml())
        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        provider = root.find("e:System/e:Provider", ns)
        fields = {
            d.get("Name"): d.text
            for d in root.findall("e:EventData/e:Data", ns)
        }

        image_path = (fields.get("ImagePath") or "").lower()

        if event_id == "7045" and image_path in ("cmd.exe", "calc.exe"):
            matches.append((provider.get("Name") if provider is not None else "N/A", fields))

print("Total records inspected:", total)
print("Matching records:", len(matches))
print("Result:", "PASS" if matches else "FAIL")

for provider, fields in matches:
    print("\nProvider:", provider)
    print("ServiceName:", fields.get("ServiceName"))
    print("ImagePath:", fields.get("ImagePath"))
    print("StartType:", fields.get("StartType"))
    print("AccountName:", fields.get("AccountName"))
