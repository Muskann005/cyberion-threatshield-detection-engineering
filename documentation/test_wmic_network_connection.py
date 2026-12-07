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
        if event_id_node is None or event_id_node.text != "3":
            continue

        fields = {
            item.get("Name"): item.text
            for item in root.findall("./e:EventData/e:Data", NS)
        }

        image = (fields.get("Image") or "").lower()
        initiated = (fields.get("Initiated") or "").lower()

        # Match the Sigma rule conditions.
        if (
            image.endswith("\\wmic.exe")
            and initiated == "true"
        ):
            matches.append(fields)

print("Matching WMIC network events:", len(matches))

for event in matches:
    print("\nImage:", event.get("Image"))
    print("Initiated:", event.get("Initiated"))
    print("Destination IP:", event.get("DestinationIp"))
    print("Destination Port:", event.get("DestinationPort"))
    print("ProcessGuid:", event.get("ProcessGuid"))

print("\nTest result:", "PASS" if matches else "FAIL")