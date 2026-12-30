"""python tools/vectors_mcp.py test-vectors <folder holding agentproof_local.py>   Exits 1 on any disagreement."""
import sys,json,base64
sys.dont_write_bytecode=True
sys.path.insert(0,sys.argv[2]); d=sys.argv[1]
import agentproof_local as A
bad=[];n=0
for v in json.load(open(d+"/manifest.json"))["vectors"]:
    if v["check"]!="log": continue
    n+=1
    try:
        t=open(d+"/"+v["file"],encoding="utf-8").read(); r=A.verify_lines(t.splitlines(),base64.b64decode(v["pubkey"]),anchor="genesis")
    except Exception as e: r=(False,"raised "+type(e).__name__)
    if bool(r[0])!=v["valid"]: bad.append(f"  {'REJECTS a valid log ' if v['valid'] else 'ACCEPTS a bad log   '} {v['file']}  {str(r[1])[:70]}")
print(f"MCP agentproof_local.verify_lines: {n-len(bad)} of {n} agree"); print("\n".join(bad))
sys.exit(1 if bad else 0)
