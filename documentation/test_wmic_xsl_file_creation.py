from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
from pathlib import Path

EVTX_FILE = Path(
    "datasets/EVTX-ATTACK-SAMPLES/Execution/"
    "exec_wmic_xsl_internet_sysmon_3_1_11.evtx"
)

NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}

matches = []

with Evtx(str(EVTX_FILE)) as log:
    for record in log.records():
        root = ET.fromstring(record.xml())

        event_id_node = root.find("./e:System/e:EventID", NS)
        if event_id_node is None or event_id_node.text != "11":
            continue

        fields = {
            item.get("Name"): item.text
            for item in root.findall("./e:EventData/e:Data", NS)
        }

        image = (fields.get("Image") or "").lower()
        target = (fields.get("TargetFilename") or "").lower()

        # Match the three conditions in the Sigma rule.
        if (
            image.endswith("\\wmic.exe")
            and target.endswith(".xsl")
        ):
            matches.append(fields)

print("Matching XSL file-creation events:", len(matches))

for event in matches:
    print("\nImage:", event.get("Image"))
    print("TargetFilename:", event.get("TargetFilename"))
    print("ProcessGuid:", event.get("ProcessGuid"))

print("\nTest result:", "PASS" if matches else "FAIL")