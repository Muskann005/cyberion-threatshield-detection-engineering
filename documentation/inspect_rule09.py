from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Persistence/persistence_hidden_local_account_sysmon.evtx")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

with Evtx(str(path)) as log:
    records = list(log.records())
    print("Total records:", len(records))

    for record in records:
        root = ET.fromstring(record.xml())
        provider = root.find("e:System/e:Provider", ns)
        fields = {
            d.get("Name"): d.text
            for d in root.findall("e:EventData/e:Data", ns)
        }
        print("\nEvent ID:", root.findtext("e:System/e:EventID", namespaces=ns))
        print("Provider:", provider.get("Name") if provider is not None else "N/A")
        print("Fields:", fields)
