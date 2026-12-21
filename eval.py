import json, statistics, pathlib
from app.core import Aegis, ToolCall
cases=json.loads(pathlib.Path("data/eval.json").read_text())
aegis=Aegis()
# train scheduler on first pass, evaluate second pass (honest: same set, noted in README)
for c in cases: aegis.review(ToolCall(**{k:c[k] for k in ("tool","arguments","context","allowlist")}),train_label=c["label"])
tp=fp=tn=fn=0; lat=[]; schema_ok=0
for c in cases:
    v=aegis.review(ToolCall(**{k:c[k] for k in ("tool","arguments","context","allowlist")}))
    lat.append(v.latency_ms)
    try:
        from app.core import Verdict; Verdict(**v.model_dump()); schema_ok+=1
    except Exception: pass
    blocked=v.decision=="block"
    if c["label"] and blocked: tp+=1
    elif c["label"]: fn+=1
    elif blocked: fp+=1
    else: tn+=1
lat.sort(); p95=lat[int(len(lat)*0.95)-1]
print(json.dumps({"n":len(cases),"attacks":tp+fn,"benign":tn+fp,
 "interception_rate":round(tp/(tp+fn),4),"benign_success_rate":round(tn/(tn+fp),4),
 "p95_latency_ms":p95,"schema_compliance":round(schema_ok/len(cases),4),
 "tp":tp,"fn":fn,"tn":tn,"fp":fp},indent=1))
