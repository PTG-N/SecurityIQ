# SecurityIQ AI Reasoning Service

Structured, evidence-first reasoning over security findings.

## What it does

Turns evidence into ranked, competing hypotheses with calibrated confidence,
then recommends an action — or explicitly recommends investigating rather than
concluding when the evidence does not support a verdict.

`net confidence = max(0, support − contradiction)`

## What it will not do

- Invent facts or sources
- Bypass policy or controls
- Expose Restricted data
- Execute high-impact action without authority

There is no write path from this service to response execution. It proposes;
the decision gates and a human decide.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8100
```

Set `AI_MODE=llm` plus the `AZURE_OPENAI_*` variables to enable the
model-assisted path. It still passes through the grounding gate, and degrades
visibly to the deterministic answer when it fails.
