# Devpost Submission Draft — AegisMARL

> Status: draft for owner review. Do not submit until the owner approves the
> final text, track selection, repository link and demo video.
> Event: ForgeHacks December 2026 · Suggested track: AI + Cybersecurity
> (confirm the track name on the live Devpost page before submitting;
> registration was initially saved under Open Innovation).

## Project name
AegisMARL — Multi-Agent Defense for Tool-Calling Agents

## Tagline
Three specialist defense agents and a MARL scheduler review every tool call,
and every block cites the security policy behind it.

## Inspiration
Tool-calling agents are useful precisely because they can act: search, read
files, run tests, send messages. That same power makes them a target.
Instructions hidden in documents or tool output, requests that quietly reach
for privileged tools, and malformed arguments can turn a helpful agent into
an unsafe one. Most guardrails answer with a single opaque score. I wanted a
defense that behaves like a small security team: specialists that each own
one risk, a coordinator that decides how hard to look, and a written policy
citation for every decision.

## What it does
AegisMARL sits in front of an agent's tool layer. For each proposed tool
call it returns an allow/block verdict with per-agent risk scores, the chosen
defense depth, latency, and retrieved policy citations:

- **InjectionSentinel** scores instruction-override and jailbreak risk in the
  surrounding text and arguments (category-level detection).
- **PrivilegeGuard** enforces the tool allowlist and flags privileged tools,
  data-exfiltration patterns and sandbox-escape paths.
- **SchemaAuditor** validates argument structure and dangerous fields.
- **MARL scheduler** — tabular Q-learning with VDN-style value decomposition
  (Q_total = sum of per-agent Q) — picks light, standard or deep defense,
  rewarding correct verdicts minus review cost.
- **RAG policy provenance** — a TF-IDF index over an 8-clause security policy
  corpus retrieves the clause that justifies each verdict.

A single-file dashboard (`dashboard.html`, also served at `/`) lets anyone try
a tool call and watch the three agents vote, the scheduler choose a depth,
and the policy citation appear.

## How we built it
Solo build in Python 3.12: FastAPI service (`POST /review`, `GET /health`),
Pydantic verdict schema, hand-written specialist detectors, a tabular
Q-learning scheduler, and TF-IDF retrieval implemented from scratch — no
heavyweight dependencies, so the whole review runs in well under a
millisecond locally. Evaluation is scripted and reproducible:
`python eval.py` for the labelled benchmark and `python eval_benign.py` for
the benign-paraphrase expansion. The dashboard is one self-contained HTML
file with inline CSS/JS; it calls the live API when served and falls back to
a clearly labelled offline demo when opened as a file.

## Challenges we ran into
Balancing interception against false positives is the whole game: a defense
that blocks everything is trivially "safe" and completely useless. That is
why the scheduler is rewarded for correct verdicts minus defense cost, and
why I added a dedicated benign-paraphrase set — 72 ordinary phrasings across
search, file reading, tests, summarisation, calculation and translation —
to measure false positives separately from interception. Keeping every
number honest was the second challenge: the labelled set is a same-set
smoke benchmark, so the submission reports it as exactly that.

## Accomplishments that we're proud of
- End-to-end working system: API, dashboard, scheduler, policy retrieval,
  evaluation scripts and tests, built solo during the event window.
- Measured local results (2026-12-21 runs): 89.2% interception (33/37) and
  97.7% benign success (43/44) on the 81-case labelled smoke benchmark;
  72/72 benign paraphrases allowed (0 false positives); review P95 latency
  around 0.06 ms; verdict schema compliance 100%.
- Explainability by construction: no verdict ships without the policy clause
  behind it.

## What we learned
Multi-agent decomposition is not just an architecture diagram — giving each
risk its own agent made failures diagnosable (which specialist missed, and
why) and made the scheduler's cost/accuracy trade-off measurable. I also
learned to distrust my own benchmark: reporting the evaluation protocol
alongside the number matters more than the number itself.

## What's next for AegisMARL
- A held-out adversarial evaluation set authored independently of the
  detector rules, reported separately from the smoke benchmark.
- An LLM auditor agent for borderline cases the rule layer scores in the
  middle band, invoked only at deep defense depth to control cost.
- Deep VDN scheduler replacing the tabular Q-table, trained in simulation.
- Framework adapters so LangGraph/Agno-style agents can insert AegisMARL as
  a tool-call middleware in a few lines.

## Built with
Python, FastAPI, Pydantic, tabular Q-learning (VDN-style decomposition),
TF-IDF retrieval, vanilla HTML/CSS/JavaScript, pytest.

## Try it out
- Repository: https://github.com/lybisme123/AegisMARL
- Run: `uvicorn app.main:app --port 8000`, then open `http://localhost:8000/`
- Evaluate: `python eval.py` and `python eval_benign.py`
- Demo video: [owner to add link after recording — see docs/demo-script.md]

## Honest limitations (keep in submission)
Rule-based detectors with no LLM judge yet; synthetic, developer-authored
evaluation sets; the 81-case benchmark trains the scheduler on a first pass
and evaluates on a second pass over the same set, so it is a smoke test, not
a held-out result; the scheduler is tabular, not deep MARL. No production
traffic or real-user data is claimed.
