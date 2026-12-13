from __future__ import annotations
import argparse,json,sys
from pathlib import Path
MAX_BYTES=10_000_000

def load(path):
 raw=Path(path).read_bytes()
 if len(raw)>MAX_BYTES:raise ValueError(f"{path}: exceeds 10 MB")
 def pairs(items):
  d={}
  for k,v in items:
   if k in d:raise ValueError(f"duplicate JSON key: {k}")
   d[k]=v
  return d
 value=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(f"invalid number: {x}")))
 if not isinstance(value,dict):raise ValueError(f"{path}: expected object")
 return value

def correlate(inventory,findings):
 assets,items=inventory.get("assets"),findings.get("findings")
 if not isinstance(assets,list) or not isinstance(items,list):raise ValueError("assets and findings must be arrays")
 by_id={}
 for i,a in enumerate(assets):
  if not isinstance(a,dict) or not isinstance(a.get("asset_id"),str) or not a["asset_id"]:raise ValueError(f"assets[{i}] requires asset_id")
  if a["asset_id"] in by_id:raise ValueError("duplicate asset_id")
  by_id[a["asset_id"]]=a
 nodes=[{"id":k,"kind":"asset","label":str(v.get("name",k))} for k,v in sorted(by_id.items())]
 edges=[];rank={"critical":4,"high":3,"medium":2,"low":1,"unknown":0}
 for i,f in enumerate(items):
  if not isinstance(f,dict) or not isinstance(f.get("asset_id"),str):raise ValueError(f"findings[{i}] requires asset_id")
  if f["asset_id"] not in by_id:continue
  sev=f.get("severity","unknown")
  if sev not in rank:raise ValueError(f"findings[{i}] has invalid severity")
  fid=f.get("finding_id",f"finding:{i}")
  nodes.append({"id":fid,"kind":"finding","label":str(f.get("title",fid)),"severity":sev})
  edges.append({"from":f["asset_id"],"to":fid,"relation":"has_finding","evidence_ref":f.get("evidence_ref")})
 return {"schema_version":"1.0","mode":"offline_explicit_links_only","network_activity":False,"nodes":nodes,"edges":edges,"summary":{"assets":len(by_id),"findings_linked":len(edges),"highest_severity":max((rank[n.get("severity","unknown")] for n in nodes if n["kind"]=="finding"),default=0)}}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inventory",required=True);p.add_argument("--findings",required=True);p.add_argument("--out");a=p.parse_args()
 try:
  s=json.dumps(correlate(load(a.inventory),load(a.findings)),indent=2,sort_keys=True)+"\\n"
  if a.out:Path(a.out).write_text(s,encoding="utf-8")
  else:print(s,end="")
  return 0
 except (OSError,ValueError,json.JSONDecodeError) as e:print(f"exposure-graph: refused: {e}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
