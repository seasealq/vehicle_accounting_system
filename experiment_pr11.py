"""Reproducible experiments for practical work 11."""
import csv, sys
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from addressing import build_plan, check_hosts, check_plan, considers_local, prefix_for

PROFILES = ({"users":40,"servers":16,"admin":8,"logs":4},{"users":70,"servers":20,"admin":10,"logs":6},{"users":50,"servers":24,"admin":12,"logs":4},{"users":80,"servers":32,"admin":12,"logs":8})

def run(number, folder_name):
    if type(number) is not int or not 0 <= number <= 40: raise ValueError("VARIANT_MUST_BE_0_TO_40")
    parent = f"10.{40+number}.0.0/24" if number else "10.11.0.0/24"
    demands = PROFILES[0] if number == 0 else PROFILES[(number-1)%4]
    folder = Path(folder_name); folder.mkdir(parents=True, exist_ok=False)
    plan = build_plan(parent, demands)
    with (folder/"address_plan.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(plan[0]),lineterminator="\n"); w.writeheader(); w.writerows(plan)
    rows=[]
    def add(s,m,v): rows.append((s,m,v))
    cases=[("A0",deepcopy(plan))]
    x=deepcopy(plan); x[1]["network"]=str(IPv4Network(x[1]["network"]).supernet()); cases.append(("A1",x))
    x=deepcopy(plan); x[0]["required"]=x[0]["capacity"]+1; cases.append(("A2",x))
    x=deepcopy(plan); x[0]["gateway"]=plan[1]["gateway"]; cases.append(("A3",x))
    x=deepcopy(plan); x[0]["gateway"]=x[0]["network"].split("/")[0]; cases.append(("A4",x))
    x=deepcopy(plan); x[0]["gateway"]=x[0]["broadcast"]; cases.append(("A5",x))
    for s,c in cases: add(s,"errors","|".join(check_plan(parent,c)) or "OK")
    net=IPv4Network(plan[1]["network"]); hosts=[("app","servers",str(net.network_address+2)),("db","servers",str(net.network_address+3))]
    add("A6","host_errors","|".join(check_hosts(plan,hosts)) or "OK")
    add("A7","host_errors","|".join(check_hosts(plan,[hosts[0],("db","servers",hosts[0][2])])) or "OK")
    root=IPv4Network(parent); a,b=str(root.network_address+10),str(root.network_address+70)
    for s,ma,mb in (("B0",24,24),("B1",26,26),("B2",26,24)):
        add(s,"A_sees_B_local",int(considers_local(f"{a}/{ma}",b))); add(s,"B_sees_A_local",int(considers_local(f"{b}/{mb}",a)))
    for method in ("vlsm","flsm"):
        try: p=build_plan(parent,demands,method=method)
        except ValueError as e: add(method,"allocation",str(e))
        else:
            used=sum(IPv4Network(r["network"]).num_addresses for r in p); add(method,"allocation","OK"); add(method,"allocated_addresses",used); add(method,"free_addresses",root.num_addresses-used)
    for d in (48,49,50):
        h=d+(d*25+99)//100+1; add(f"C{d}","required",h); add(f"C{d}","prefix",prefix_for(h))
    with (folder/"observations.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.writer(f,lineterminator="\n"); w.writerow(("series","metric","value")); w.writerows(rows)
    print(parent); print(folder)

if __name__=="__main__": run(int(sys.argv[1]) if len(sys.argv)>1 else 0,sys.argv[2] if len(sys.argv)>2 else "pr11_results")
