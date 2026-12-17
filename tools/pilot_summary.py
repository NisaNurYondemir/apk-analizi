"""Pilot özeti: Monkey olay dağılımı, ön plan oranı, tetikleyiciler, süre ve v1 / v2(a) / v2(b) D skorları.

  python tools\\pilot_summary.py --runs runs_v2_pilot --a results_v2_pilot\\a --b results_v2_pilot\\b
"""
import argparse
import collections
import json
import re
from datetime import datetime
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
D = ["D1", "D2", "D3", "D4", "D5"]


def monkey_dist(p: Path) -> dict:
    c = collections.Counter()
    if not p.exists():
        return {}
    for line in p.read_text(errors="replace").splitlines():
        m = re.match(r":Sending (\w+)", line)
        if m:
            c[m.group(1)] += 1
        elif line.startswith(":Switch"):
            c["AppSwitch"] += 1
    return dict(c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="runs_v2_pilot")
    ap.add_argument("--a")
    ap.add_argument("--b")
    a = ap.parse_args()
    v1 = pd.read_csv(ROOT / "results_ozellik" / "features_D.csv").set_index("sha256")
    v1c = pd.read_csv(ROOT / "results_ozellik" / "features_D_controls.csv").set_index("sha256")
    v1 = pd.concat([v1, v1c])
    fa = pd.read_csv(Path(a.a) / "features_D.csv").set_index("sha256") if a.a else None
    fb = pd.read_csv(Path(a.b) / "features_D.csv").set_index("sha256") if a.b else None
    rows = []
    for mp in sorted((ROOT / a.runs).glob("*/meta.json")):
        m = json.loads(mp.read_text(encoding="utf-8"))
        s = m["sha256"]
        dur = (datetime.fromisoformat(m["finished"]) - datetime.fromisoformat(m["started"])).total_seconds()
        md = monkey_dist(mp.parent / "monkey.log")
        tot = sum(md.values()) or 1
        tr = m.get("triggers", {})

        def tflag(k):
            t = tr.get(k)
            if not t:
                return "-"
            if t.get("applicable") is False:
                return "n/a"
            return "ok" if t.get("applied") else "FAIL"
        fg = m.get("foreground", {})
        r = {"sha": s[:10], "status": m["status"], "pkg": (m.get("package") or "")[:28],
             "ui": m.get("ui_driver"), "sure_s": round(dur), "obs_s": m.get("observed_s"),
             "monkey": " ".join(f"{k}:{round(100 * v / tot)}%" for k, v in sorted(md.items(), key=lambda x: -x[1])),
             "n_events": sum(md.values()), "fg_oran": fg.get("ratio"), "relaunch": fg.get("relaunches"),
             "acc": tflag("accessibility"), "nls": tflag("notification_listener"), "smsrole": tflag("sms_role"),
             "sms": "".join("✓" if tr.get(k, {}).get("applied") else "✗" for k in ("sms1", "sms2", "sms3")),
             "call": tflag("call"), "bcast": tflag("broadcasts"),
             "port_blk": m.get("port_block_total"),
             "cap3000": sum(bool(x.get("first_cap_reached")) for x in m.get("snapshots", [])),
             "tokens": [x.get("n_tokens") for x in m.get("snapshots", [])],
             "errors": len(m.get("errors", []))}
        for lab, f in (("v1", v1), ("b", fb), ("a", fa)):
            if f is not None and s in f.index:
                r[lab] = "/".join("NA" if pd.isna(f.loc[s, d]) else str(int(f.loc[s, d])) for d in D)
            else:
                r[lab] = "-"
        rows.append(r)
    df = pd.DataFrame(rows)
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 80)
    print(df.to_string(index=False))


if __name__ == "__main__":
    main()
