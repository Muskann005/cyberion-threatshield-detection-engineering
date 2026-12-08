import glob, re, ipaddress, xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
PATS = ["Execution/exec_persist_rundll32_mshta*.evtx", "Execution/exec_wmic_xsl*.evtx", "Execution/*mshta*.evtx", "Credential Access/*procdump*.evtx", "Credential Access/*lsass*.evtx"]
DOM = re.compile(r"https?://([^/\s\x22\x27]+)")
HASH = re.compile(r"(MD5|SHA1|SHA256|IMPHASH)=([0-9A-Fa-f]+)")
files = set()
for p in PATS:
    files.update(glob.glob("datasets/EVTX-ATTACK-SAMPLES/" + p))
for f in sorted(files):
    found = set()
    with Evtx(f) as log:
        for r in log.records():
            try:
                root = ET.fromstring(r.xml())
            except Exception:
                continue
            eid = root.find("e:System/e:EventID", NS).text
            if eid not in ("1", "3", "22"):
                continue
            d = {x.get("Name"): (x.text or "") for x in root.findall("e:EventData/e:Data", NS)}
            if eid == "1":
                for a, v in HASH.findall(d.get("Hashes", "")):
                    if a in ("SHA256", "SHA1"):
                        found.add((a.lower(), v.lower(), d.get("Image", "")))
                for h in DOM.findall(d.get("CommandLine", "")):
                    found.add(("url-host", h, "command line"))
            elif eid == "3":
                try:
                    g = ipaddress.ip_address(d.get("DestinationIp", "")).is_global
                except ValueError:
                    g = False
                if g:
                    found.add(("public-ip", d["DestinationIp"] + ":" + d.get("DestinationPort", ""), d.get("Image", "")))
            else:
                if d.get("QueryName"):
                    found.add(("dns-query", d["QueryName"], d.get("Image", "")))
    print("==", f.split("EVTX-ATTACK-SAMPLES")[1], len(found))
    for t in sorted(found)[:30]:
        print("  ", t)
