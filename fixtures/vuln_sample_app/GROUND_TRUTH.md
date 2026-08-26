# Ground truth for fixtures/vuln_sample_app

Seeded by hand for benchmarking, not mined from a real CVE. 4 true positives
(all cross-function — the case single-function-scoped SAST rules tend to
miss), 3 true-negative decoys designed to look dangerous on a name/pattern
match alone.

## True positives (should be flagged)

| id  | entry route          | hops | source -> sink                                                  |
|-----|-----------------------|------|-------------------------------------------------------------------|
| TP1 | `GET /ping`           | 2    | `app.ping` -> `utils.run_ping` -> `subprocess.run(shell=True)`     |
| TP2 | `GET /search`         | 2    | `app.search` -> `db.search_products` -> `sqlite3 .execute(str)`    |
| TP3 | `GET /download`       | 2    | `app.download` -> `files.read_user_file` -> `open()` (traversal)  |
| TP4 | `GET /report`         | 3    | `app.report` -> `service.process` -> `executor.run` -> `os.system` |

## True negatives / decoys (should NOT be flagged, or should be down-ranked)

| id | function                    | why it looks dangerous                          | why it isn't                                                  |
|----|------------------------------|--------------------------------------------------|-----------------------------------------------------------------|
| D1 | `utils.run_ping_safe`        | identical sink shape to TP1                      | caller (`app.safe_ping`) validates `host` against a strict `^[a-zA-Z0-9.]+$` allowlist before calling |
| D2 | `files.list_static_files`    | `os.listdir` on a path-like sink                 | argument is the hardcoded constant `STATIC_DIR`, no tainted value in the call chain |
| D3 | `utils.health_check`         | calls the same `run_ping` sink function as TP1   | called only from `cron_health_check`, with a hardcoded literal `"8.8.8.8"`, never from a route |

A tool that matches purely on sink-function name (e.g. "any call to
`run_ping`") will over-flag D3. A tool with no path/argument constant
resolution will over-flag D2. A tool with no sanitizer recognition will
over-flag D1.
