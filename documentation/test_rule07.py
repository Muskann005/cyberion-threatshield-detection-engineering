from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET

path = r"datasets\EVTX-ATTACK-SAMPLES\Defense Evasion\DE_1102_security_log_cleared.evtx"
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = 0

with Evtx(path) as log:
    for record in log.records():
        total += 1
        root = ET.fromstring(record.xml())
        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        if event_id == "1102":
            matches += 1
            print("MATCH:", event_id)
            print("Computer:", root.findtext("e:System/e:Computer", namespaces=ns))

print("\nRule 7 Dataset Test")
print("Total records inspected:", total)
print("Matching records:", matches)
print("Result:", "PASS" if matches > 0 else "FAIL")
