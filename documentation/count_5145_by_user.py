import re, collections
from Evtx.Evtx import Evtx

f = r".\datasets\EVTX-ATTACK-SAMPLES\Discovery\discovery_bloodhound.evtx"
c = collections.Counter()
with Evtx(f) as log:
    for r in log.records():
        x = r.xml()
        if ">5145<" not in x:
            continue
        m = re.search(r'Name="SubjectUserName">([^<]*)<', x)
        c[m.group(1) if m else "?"] += 1
print(c)
