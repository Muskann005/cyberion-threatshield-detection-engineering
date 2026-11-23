from Evtx.Evtx import Evtx
from pathlib import Path
from collections import Counter
import xml.etree.ElementTree as ET

counts = Counter()
files = list(Path("datasets/EVTX-ATTACK-SAMPLES").rglob("*.evtx"))

for path in files:
    try:
        with Evtx(str(path)) as log:
            for record in log.records():
                try:
                    root = ET.fromstring(record.xml())
                    provider = root.find(".//{*}Provider")
                    name = provider.get("Name", "Unknown") if provider is not None else "Unknown"
                    counts[name] += 1
                except Exception:
                    pass
    except Exception:
        pass

print("Distinct providers:", len(counts))
for name, total in counts.most_common(20):
    print(name, ":", total)
