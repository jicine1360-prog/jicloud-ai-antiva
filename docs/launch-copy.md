# Launch copy — JICloud AI Antiva

> Status: draft. PyPI publish requires a one-time Trusted Publisher setup
> (pypi.org → Publishing → Add a new publisher: project `ai-antivirus`,
> owner `jicine1360-prog`, repo `jicloud-ai-antiva`, workflow
> `release.yml`, environment `pypi`). Until the first tag is published,
> `pip install ai-antivirus` will 404 — post after the first release.

## Hacker News (Show HN)

**Title:** Show HN: Antiva – scan AI model files without deserializing them

**Body:**

Loading a `.pt` file with `torch.load` runs embedded pickle code. I built
Antiva to triage untrusted model artifacts *before* they reach a loader:
it never deserializes or executes the file — it hashes it, validates
format headers (safetensors, GGUF, ZIP), inspects ZIP metadata, and
emits a JSON risk report.

```bash
pip install ai-antivirus
ai-model-scan model.pt
# status: review
# [medium] pickle_framed_artifact: Artifact is a pickle stream; loading it
# can execute arbitrary code. (pickle protocol 4)
```

Also includes a guard daemon (watch mode, quarantine, threat-feed
matching, HTTP API, audit log). Pre-release alpha — `clean` means "no
signal found by the implemented checks", not a malware certification.
Feedback on the threat model and false-positive rate welcome.

Repo: https://github.com/jicine1360-prog/jicloud-ai-antiva

## Reddit — r/MachineLearning

**Title:** I built a zero-deserialization scanner for AI model files
(pickle `.pt` files execute code on load)

**Body:**

`torch.load` on an untrusted `.pt` / `.bin` / `.ckpt` is arbitrary code
execution. Antiva is a small Python tool that inspects model artifacts
without ever deserializing them: SHA-256 integrity, safetensors/GGUF/ZIP
header validation, ZIP metadata inspection, and JSON/JSONL risk reports.
It also ships a watch-mode guard with quarantine and a threat feed.

Honest scope: it's a triage signal, not a malware certifier. Alpha,
MIT licensed, PyPI + Linux/Windows/Android builds.

https://github.com/jicine1360-prog/jicloud-ai-antiva

## Reddit — r/netsec

**Title:** Antiva: static triage for AI model artifacts (no deserialization)

**Body:**

Model files are a supply-chain vector: pickle-based formats execute code
at load time. Antiva statically inspects artifacts (hash, header
validation, ZIP metadata, pickle framing detection) and reports risk
without executing anything. Includes a guard daemon with watch mode,
quarantine, and an audit log. Alpha — looking for feedback on detection
coverage and false positives.

https://github.com/jicine1360-prog/jicloud-ai-antiva

## X / Twitter thread

1/ Loading a `.pt` model file with `torch.load` executes embedded pickle
code. Most people don't check before loading.

2/ I built Antiva — a scanner that inspects AI model files *without*
deserializing them. Hash, header validation, pickle-framing detection,
JSON risk reports.

3/ `pip install ai-antivirus` → `ai-model-scan model.pt` → `status: review`

4/ Plus a guard daemon: watch mode, quarantine, threat feed, HTTP API.
Alpha, MIT. Feedback welcome 👇
https://github.com/jicine1360-prog/jicloud-ai-antiva
