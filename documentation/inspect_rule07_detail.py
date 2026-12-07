from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET

path = r"datasets\EVTX-ATTACK-SAMPLES\Defense Evasion\DE_1102_security_log_cleared.evtx"
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

with Evtx(path) as log:
    for record in log.records():
        root = ET.fromstring(record.xml())
        event_id = root.findtext("e:System/e:EventID", namespaces=ns)
        if event_id == "1102":
            print("Full Event 1102 XML:")
            print(ET.tostring(root, encoding="unicode"))
            break
