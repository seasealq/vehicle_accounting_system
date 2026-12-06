"""Короткая сводка фактически сохранённых экспериментов для снимка."""
import argparse, csv, json
from collections import Counter
from pathlib import Path

root = Path(__file__).parent
parser=argparse.ArgumentParser(); parser.add_argument('--ab',action='store_true'); parser.add_argument('--rotation',action='store_true'); args=parser.parse_args()
rows = list(csv.DictReader((root / "observations.csv").open(encoding="utf-8")))
if args.ab:
    selected=[r for r in rows if r['series'] in {'A0','A1','A2','B0','B1'}]
    print("A/B summary (3 trials per condition)")
    for code in ('A0','A1','A2','B0','B1'):
        group=[r for r in selected if r['series']==code]
        print(code+":", "; ".join(f"{r['metric']}={r['value']}" for r in group))
    raise SystemExit(0)
if args.rotation:
    data=json.loads((root/'rotation.json').read_text(encoding='utf-8'))
    print(f"P3 rotation: submitted={data['submitted']} retained={data['retained']} lost={data['submitted']-data['retained']}")
    for item in data['files']:
        print(f"{item['file']}: {item['bytes']} bytes, {item['records']} JSONL records")
    raise SystemExit(0)
print("observations:", len(rows))
print("measurements:", len(rows))
print("series:", dict(Counter(row["series"] for row in rows)))
for row in rows:
    print(f"{row['series']} trial={row['trial']} {row['metric']}={row['value']}")
print("rotation:")
data = json.loads((root / "rotation.json").read_text(encoding="utf-8"))
print(f"submitted={data['submitted']} retained={data['retained']} lost={data['submitted']-data['retained']}")
for item in data["files"]:
    print(f"{item['file']} bytes={item['bytes']} records={item['records']}")
