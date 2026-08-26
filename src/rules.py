"""Source/sink pattern definitions used by the taint analyzer.

Deliberately small and explicit — this is a demo-scoped rule set (Flask
request params as the only source family, five sink families), not a
general-purpose ruleset. See README.md for scope/limitations.
"""

# Call chains that introduce untrusted external input when their return
# value is assigned to a variable, e.g. `x = request.args.get("y")`.
SOURCE_CALL_CHAINS = {
    ("request", "args", "get"),
    ("request", "form", "get"),
    ("request", "values", "get"),
    ("request", "json", "get"),
}

# Attribute names recognized as a validating regex check when guarding an
# early return/raise, e.g. `if not PATTERN.match(x or ""): return ...`.
SANITIZER_METHODS = {"match", "fullmatch", "search"}

SINK_SPECS = [
    {
        "id": "command-injection",
        "chains": {("subprocess", "run"), ("subprocess", "Popen"), ("subprocess", "call")},
        "arg_index": 0,
        "requires_kwarg": ("shell", True),
    },
    {
        "id": "command-injection",
        "chains": {("os", "system")},
        "arg_index": 0,
        "requires_kwarg": None,
    },
    {
        "id": "code-injection",
        "chains": {("eval",), ("exec",)},
        "arg_index": 0,
        "requires_kwarg": None,
    },
    {
        "id": "sql-injection",
        "chain_suffix": ("execute",),
        "arg_index": 0,
        "requires_kwarg": None,
    },
    {
        "id": "path-traversal",
        "chains": {("open",)},
        "arg_index": 0,
        "requires_kwarg": None,
    },
    {
        "id": "path-disclosure",
        "chains": {("os", "listdir")},
        "arg_index": 0,
        "requires_kwarg": None,
    },
]
