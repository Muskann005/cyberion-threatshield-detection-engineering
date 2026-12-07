from Evtx.Evtx import Evtx
from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/EVTX-ATTACK-SAMPLES/Credential Access/sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx")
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

        source = (fields.get("SourceImage") or "").lower()
        target = (fields.get("TargetImage") or "").lower()
        access = fields.get("GrantedAccess", "").lower()

        if (
            event_id == "10"
            and target.endswith("\\lsass.exe")
            and source.endswith(("\\procdump.exe", "\\procdump64.exe"))
            and access == "0x001fffff"
        ):
            matches.append(fields)

print("Total records inspected:", total)
print("Matching records:", len(matches))
print("Result:", "PASS" if matches else "FAIL")

for item in matches:
    print("\nSource:", item.get("SourceImage"))
    print("Target:", item.get("TargetImage"))
    print("GrantedAccess:", item.get("GrantedAccess"))
    print("Source PID:", item.get("SourceProcessId"))
    print("Target PID:", item.get("TargetProcessId"))
