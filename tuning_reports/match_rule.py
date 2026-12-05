import sys, re
import xml.etree.ElementTree as ET
import yaml
from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

def match_field(event, key, expected):
    field, *mods = key.split("|")
    actual = event.get(field)
    if actual is None:
        return False
    actual = actual.lower()
    values = expected if isinstance(expected, list) else [expected]
    values = [str(v).lower() for v in values]
    def test(v):
        if "contains" in mods:
            return v in actual
        if "startswith" in mods:
            return actual.startswith(v)
        if "endswith" in mods:
            return actual.endswith(v)
        return actual == v
    results = [test(v) for v in values]
    return all(results) if "all" in mods else any(results)

def eval_selection(event, sel):
    return all(match_field(event, k, v) for k, v in sel.items())

def eval_condition(cond, results):
    def repl(m):
        w = m.group(0)
        if w in ("and", "or", "not"):
            return w
        return str(results[w])
    expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*", repl, cond)
    return eval(expr, {"__builtins__": {}}, {})

def main(rule_path, evtx_path):
    rule = yaml.safe_load(open(rule_path))
    det = rule["detection"]
    cond = det["condition"]
    sels = {k: v for k, v in det.items() if k != "condition"}
    total = 0
    hits = []
    with Evtx(evtx_path) as log:
        for record in log.records():
            try:
                root = ET.fromstring(record.xml())
            except Exception:
                continue
            eid = root.find("e:System/e:EventID", NS).text
            if eid != "13":
                continue
            total += 1
            event = {"EventID": eid}
            for d in root.findall("e:EventData/e:Data", NS):
                event[d.get("Name")] = d.text or ""
            results = {name: eval_selection(event, s) for name, s in sels.items()}
            if eval_condition(cond, results):
                t = root.find("e:System/e:TimeCreated", NS).get("SystemTime")
                hits.append((t, event))
    print("Rule:", rule["title"], "|", rule_path)
    print("Event ID 13 records checked:", total)
    print("Matches:", len(hits))
    for t, e in hits:
        print(" -", t, "| Image:", e.get("Image"))
        print("     TargetObject:", e.get("TargetObject", "").split("\\")[-1])
        print("     Details:", e.get("Details"))

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
