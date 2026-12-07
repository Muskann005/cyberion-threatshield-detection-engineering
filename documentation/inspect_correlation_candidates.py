from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

files = [
    Path("datasets/EVTX-ATTACK-SAMPLES/Execution/exec_wmic_xsl_internet_sysmon_3_1_11.evtx"),
    Path("datasets/EVTX-ATTACK-SAMPLES/Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx")
]

ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

for path in files:
    print("\n==========", path.name, "==========")
    with Evtx(str(path)) as log:
        for record in log.records():
            root = ET.fromstring(record.xml())
            system = root.find("e:System", ns)
            fields = {
                d.get("Name"): d.text
                for d in root.findall("e:EventData/e:Data", ns)
            }
            print({
                "EventID": root.findtext("e:System/e:EventID", namespaces=ns),
                "TimeCreated": system.find("e:TimeCreated", ns).get("SystemTime") if system.find("e:TimeCreated", ns) is not None else None,
                "Computer": system.findtext("e:Computer", namespaces=ns),
                "Fields": fields
            })
