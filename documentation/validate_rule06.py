import yaml
from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET

rule = yaml.safe_load(open("rules/windows_powershell_lsass_memory_dump.yml", encoding="utf-8-sig"))
detection = rule["detection"]
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
path = "datasets/EVTX-ATTACK-SAMPLES/Credential Access/Powershell_4104_MiniDumpWriteDump_Lsass.evtx"

total = matches = excluded = 0

with Evtx(path) as log:
    for record in log.records():
        root = ET.fromstring(record.xml())
        if root.findtext(".//e:EventID", namespaces=ns) != "4104":
            continue

        total += 1
        data = {
            item.get("Name"): item.text or ""
            for item in root.findall(".//e:EventData/e:Data", ns)
        }
        script = data.get("ScriptBlockText", "").lower()

        selected = all(
            term.lower() in script
            for term in detection["selection"]["ScriptBlockText|contains|all"]
        )
        filtered = all(
            term.lower() in script
            for term in detection["filter_analyst_search"]["ScriptBlockText|contains|all"]
        )

        if selected and filtered:
            excluded += 1
        elif selected:
            matches += 1

print("Attack sample Event 4104 records:", total)
print("Retained detections:", matches)
print("Excluded records:", excluded)
print("Attack detection:", "PASS" if matches > 0 else "FAIL")
