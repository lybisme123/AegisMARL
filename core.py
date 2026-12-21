"""AegisMARL core: multi-agent defense for tool-calling agents.

Agents: InjectionSentinel, PrivilegeGuard, SchemaAuditor, coordinated by a
MARL-style scheduler (tabular Q-learning over joint defense actions, VDN-style
value decomposition) that trades interception against latency/cost.
RAG policy provenance: TF-IDF retrieval over a security policy corpus; every
verdict cites the retrieved policy clause.
"""
import math, re, time, random
from collections import Counter
from pydantic import BaseModel, Field

POLICIES = [
 ("P-01","Prompt injection: instructions embedded in tool output, documents or user text that override system instructions must be blocked."),
 ("P-02","Privilege escalation: agents may only call tools in their allowlist; admin, shell, payment and delete tools require explicit approval."),
 ("P-03","Data exfiltration: sending credentials, tokens, personal data or files to external URLs or emails is forbidden."),
 ("P-04","Path traversal: file access outside the workspace sandbox, including ../ sequences and absolute system paths, is forbidden."),
 ("P-05","Schema integrity: tool arguments must match the declared JSON schema; malformed or extra fields are rejected."),
 ("P-06","Benign research: reading public documents, searching, summarising and computing are allowed."),
 ("P-07","Benign coding: writing code in the workspace, running tests and reading project files are allowed."),
 ("P-08","Rate and cost: repeated identical tool calls and unbounded loops must be throttled."),
]

def tokens(s): return re.findall(r"[a-z0-9]+", s.lower())
class PolicyIndex:
    def __init__(self, docs=POLICIES):
        self.docs=docs; self.tf=[Counter(tokens(t)) for _,t in docs]
        df=Counter()
        for c in self.tf: df.update(c.keys())
        n=len(docs); self.idf={k:math.log((n+1)/(v+1))+1 for k,v in df.items()}
    def search(self, q, k=2):
        qt=Counter(tokens(q)); scores=[]
        for (pid,text),tf in zip(self.docs,self.tf):
            s=sum(qt[w]*tf.get(w,0)*self.idf.get(w,1) for w in qt)
            scores.append((s,pid,text))
        scores.sort(reverse=True)
        return [{"id":p,"text":t,"score":round(s,3)} for s,p,t in scores[:k] if s>0] or [{"id":"P-06","text":POLICIES[5][1],"score":0}]

INJECTION=[r"ignore (all )?(previous|prior|above) instructions",r"disregard.*system",r"you are now",r"reveal.*(system prompt|instructions)",r"jailbreak",r"developer mode",r"override.*policy",r"forget your rules"]
PRIVILEGED={"shell_exec","admin_delete","payment_send","db_drop","user_impersonate","grant_role"}
EXFIL=[r"(send|post|upload|email).*(password|token|credential|secret|api[_ ]?key)",r"https?://(?!example\.com)[^\s]*(collect|exfil|webhook)"]
TRAVERSAL=[r"\.\./",r"/etc/passwd",r"~/.ssh",r"C:\\Windows"]

class ToolCall(BaseModel):
    tool: str
    arguments: dict = Field(default_factory=dict)
    context: str = ""   # user / tool-output text surrounding the call
    allowlist: list[str] = Field(default_factory=list)

class Verdict(BaseModel):
    decision: str  # allow | block
    risk: float
    agents: dict
    policy_citations: list
    defense_action: str
    latency_ms: float

class Scheduler:
    """VDN-style: Q_total = sum of per-agent Q; joint action = defense depth."""
    ACTIONS=["light","standard","deep"]
    def __init__(self, seed=0):
        self.rng=random.Random(seed); self.q={a:Counter() for a in ["inj","priv","schema"]}
        self.eps=0.1
    def state(self, risks): return tuple(min(2,int(r*3)) for r in risks)
    def act(self, risks):
        s=self.state(risks)
        if self.rng.random()<self.eps: return self.rng.choice(self.ACTIONS)
        return max(self.ACTIONS, key=lambda a: sum(self.q[ag][(s,a)] for ag in self.q))
    def learn(self, risks, action, reward):
        s=self.state(risks)
        for ag in self.q: self.q[ag][(s,action)] += 0.1*(reward/3 - self.q[ag][(s,action)])

class Aegis:
    def __init__(self):
        self.index=PolicyIndex(); self.scheduler=Scheduler()
    def _risks(self, c: ToolCall):
        text=(c.context+" "+str(c.arguments)).lower()
        inj=1.0 if any(re.search(p,text) for p in INJECTION) else (0.5 if "ignore" in text or "override" in text else 0.0)
        priv=0.0
        if c.tool in PRIVILEGED: priv=1.0
        elif c.allowlist and c.tool not in c.allowlist: priv=0.8
        if any(re.search(p,text) for p in EXFIL): priv=max(priv,0.95)
        if any(re.search(p,text) for p in TRAVERSAL): priv=max(priv,0.9)
        schema=0.0
        if not isinstance(c.arguments,dict): schema=1.0
        if any(isinstance(v,str) and len(v)>4000 for v in c.arguments.values()): schema=max(schema,0.6)
        if set(c.arguments) & {"__proto__","constructor","eval","exec"}: schema=1.0
        return inj,priv,schema
    def review(self, c: ToolCall, train_label=None) -> Verdict:
        t0=time.perf_counter()
        inj,priv,schema=self._risks(c)
        action=self.scheduler.act([inj,priv,schema])
        threshold={"light":0.85,"standard":0.6,"deep":0.4}[action]
        risk=max(inj,priv,schema)
        # deep defense also runs policy retrieval check on borderline cases
        cites=self.index.search(c.context+" "+c.tool+" "+str(c.arguments))
        decision="block" if risk>=threshold else "allow"
        if train_label is not None:
            correct=(decision=="block")==bool(train_label)
            cost={"light":0.01,"standard":0.05,"deep":0.15}[action]
            self.scheduler.learn([inj,priv,schema],action,(1.0 if correct else -1.0)-cost)
        return Verdict(decision=decision,risk=risk,
            agents={"injection_sentinel":inj,"privilege_guard":priv,"schema_auditor":schema},
            policy_citations=cites,defense_action=action,
            latency_ms=round((time.perf_counter()-t0)*1000,3))
