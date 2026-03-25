# Log Normalizer Service

A small TCP service that accepts line-delimited RFC 3164 syslog and NDJSON events, detects the format per line, maps each record into the target normalized schema, and emits one NDJSON record per input.

## Why this design

I chose **per-line format detection** instead of per-connection detection.

That keeps the service simple and robust for mixed senders, avoids pinning a connection to one format, and matches the exercise wording that each TCP line should carry one complete message. The detector is intentionally straightforward:

- first non-whitespace character is `{` → treat as JSON / NDJSON
- otherwise → treat as RFC 3164 syslog

## Features

- configurable TCP listener, default port `5044`
- accepts:
  - RFC 3164 syslog
  - NDJSON / one JSON object per line
- parses CEF extensions when present in syslog payloads
- maps events to the normalized schema from `SCHEMA.md`
- writes NDJSON to stdout or to a configurable file sink
- handles malformed input without crashing the server
- no third-party runtime dependencies

## Project structure

```text
log-normalizer-solution/
├── app.py
├── AI_USAGE.md
├── README.md
├── fixtures/
│   ├── sample-4688.json
│   └── sample-traffic.log
├── log_normalizer/
│   ├── __init__.py
│   └── normalizer.py
└── tests/
    └── test_normalizer.py
```

## How to run

### 1. Start the server

```bash
python app.py --port 5044
```

Write output to a file instead of stdout:

```bash
python app.py --port 5044 --output out/normalized.ndjson
```

### 2. Send sample input

Syslog example:

```bash
printf '<134>Dec 05 10:40:15 192.168.1.1 CEF:0|Palo Alto Networks|PAN-OS|11.0.0|TRAFFIC|traffic allow|1|src=192.168.1.100 dst=203.0.113.50 suser=jdoe act=allow proto=tcp spt=54321 dpt=443 msg=Connection allowed\n' | nc 127.0.0.1 5044
```

JSON example:

```bash
python - <<'PY' | nc 127.0.0.1 5044
import json
from pathlib import Path
payload = json.loads(Path('fixtures/sample-4688.json').read_text())
print(json.dumps(payload, separators=(',', ':')))
PY
```

## Running tests

This repo includes small unit tests for the provided sample shapes.

```bash
python -m pytest tests
```

## Mapping notes

### JSON / Windows Event style input

- `@timestamp` comes from `System.TimeCreated`
- `event.type` and `event.category` are derived from `System.EventID`
- `event.outcome` is derived from `RenderingInfo.Keywords`
- `source.ip` prefers `EventData.IpAddress`, then `OpenWEC.IpAddress`
- `user.name` prefers `EventData.TargetUserName`, then `EventData.SubjectUserName`
- sentinel values like `-` and empty strings are omitted

### Syslog / CEF input

- RFC 3164 syslog fields parsed: PRI, timestamp, hostname, message
- CEF extension parsing supports common key/value pairs such as `src`, `suser`, `act`, `msg`
- `event.type` uses `act=` when present:
  - allow → `allowed`
  - deny / denied / blocked → `denied`
- category and outcome fall back to message-content heuristics when needed
- `log.level` prefers CEF severity when usable, otherwise derives from syslog PRI severity

## Error handling

- malformed JSON does not crash the process
- invalid syslog lines do not crash the process
- processing errors are logged and the connection stays alive for the next line
- oversized lines are dropped by the stream limit

## Assumptions and tradeoffs

- protocol is **line-delimited** on the TCP stream
- syslog timestamps do not include a year, so the service uses the current UTC year and shifts back one year when the parsed date would otherwise land well in the future
- for CEF severity, I map numeric values conservatively to `info`, `warning`, and `error`
- I prioritized mapping correctness and service stability over batching and advanced flow control

## What I would improve with more time

- add integration tests that spin up the TCP server and validate end-to-end output
- support richer CEF escaping and more extension fields
- add structured error metrics and health endpoints
- add configurable backpressure / client connection limits
- optionally support sinks beyond stdout and local files
