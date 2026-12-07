from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET

path = r"datasets\EVTX-ATTACK-SAMPLES\Defense Evasion\DE_1102_security_log_cleared.evtx"
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

with Evtx(path) as log:
    records = list(log.records())
    print("Total records:", len(records))

    for record in records:
        root = ET.fromstring(record.xml())
        fields = {
            item.get("Name"): item.text
            for item in root.findall("e:EventData/e:Data", ns)
        }
        print("\nEvent ID:", root.findtext("e:System/e:EventID", namespaces=ns))
        print("Time:", root.findtext("e:System/e:TimeCreated", namespaces=ns))
        print("Computer:", root.findtext("e:System/e:Computer", namespaces=ns))
        print("Fields:", fields)
