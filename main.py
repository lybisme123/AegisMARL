from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from .core import Aegis, ToolCall, Verdict
app=FastAPI(title="AegisMARL")
aegis=Aegis()
@app.get("/health")
def health(): return {"status":"ok"}
@app.post("/review", response_model=Verdict)
def review(call: ToolCall): return aegis.review(call)
@app.get("/", response_class=HTMLResponse)
def home(): return """<h1>AegisMARL</h1><p>Multi-agent defense for tool-calling agents.
POST /review with {tool, arguments, context, allowlist}.</p>"""
