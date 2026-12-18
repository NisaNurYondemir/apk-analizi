"""pcap özetini çıkarır (Işıl makinesi için). Her runs_v2/<sha>/net.pcap -> analyze_pcap -> JSON.
Çıktı zip'inde yalnız runs_v2/<sha>/net_pcap.json dosyaları var; pcap'in kendisi ve yük baytları yok.
Kullanım:  python tools\\pcap_ozet.py runs_v2 pcap_ozet_isil.zip
"""
import json, sys, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "static"))
from pcap_utils import analyze_pcap, summary_to_json  # noqa: E402

runs, dst = Path(sys.argv[1]), sys.argv[2]
n = err = 0
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
    for p in sorted(runs.glob("*/net.pcap")):
        o = analyze_pcap(str(p))
        err += bool(o["error"])
        z.writestr(f"runs_v2/{p.parent.name}/net_pcap.json", json.dumps(summary_to_json(o)))
        n += 1
print(f"{n} pcap özetlendi ({err} okunamadı) -> {dst}")
