from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

p = Path("datasets/Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx")
if not p.exists():
    p = Path("datasets/EVTX-ATTACK-SAMPLES/Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx")

ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

with Evtx(str(p)) as f:
    records = list(f.records())
    print("Total records:", len(records))

    for record in records:
        root = ET.fromstring(record.xml())
        provider = root.find("e:System/e:Provider", ns)
        fields = {
            item.get("Name"): item.text
            for item in root.findall("e:EventData/e:Data", ns)
        }

        print("\nEvent ID:", root.findtext("e:System/e:EventID", namespaces=ns))
        print("Provider:", provider.get("Name") if provider is not None else "N/A")
        print("Fields:", fields)
