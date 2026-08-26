"""Interprocedural taint analysis over a flat directory of Python modules.

Algorithm:
  1. Parse every .py file, register its top-level functions and its
     `from X import Y` local-name -> qualified-name map.
  2. Run a worklist/BFS over (function, tainted_params) pairs. Every
     function starts on the worklist once with no seeded taint (to find
     taint that originates *inside* it, e.g. `request.args.get(...)`).
  3. Analyzing a function is a flow-insensitive-ish linear pass over its
     body that tracks a `local_taint` set of variable names, recognizes a
     narrow sanitizer-guard idiom, flags sink hits, and records any calls
     to other project functions that pass a tainted argument.
  4. Each such call re-enters the worklist seeded with the callee's
     newly-tainted parameter names, which is how taint crosses function
     boundaries — the thing single-function-scoped pattern rules miss.

Known limitations (documented, not hidden): branch-insensitive (an if/else
is flattened, not modeled as alternate taint states), no loop fixed-point
beyond one visit per (function, tainted-params) pair, no keyword-argument
handling for cross-function calls (positional only), no class methods
(top-level functions only), single-hardcoded assumption that each project
module is a flat file (`module.py` -> qualname prefix `module`).
"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from .rules import SANITIZER_METHODS, SINK_SPECS, SOURCE_CALL_CHAINS

MAX_DEPTH = 12


@dataclass
class FunctionInfo:
    qualname: str
    module: str
    node: ast.FunctionDef
    param_names: list[str]
    import_map: dict[str, str]


@dataclass
class Project:
    functions: dict[str, FunctionInfo] = field(default_factory=dict)


def load_project(root: Path) -> Project:
    project = Project()
    for path in sorted(root.glob("*.py")):
        module = path.stem
        tree = ast.parse(path.read_text(), filename=str(path))
        import_map: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local = alias.asname or alias.name
                    import_map[local] = f"{node.module}.{alias.name}"
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                qualname = f"{module}.{node.name}"
                param_names = [a.arg for a in node.args.args]
                project.functions[qualname] = FunctionInfo(
                    qualname=qualname,
                    module=module,
                    node=node,
                    param_names=param_names,
                    import_map=import_map,
                )
    return project


def _call_chain(call_node: ast.Call) -> tuple[str, ...]:
    parts: list[str] = []
    node = call_node.func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    parts.reverse()
    return tuple(parts)


def _is_tainted_expr(expr: ast.expr, local_taint: set[str]) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id in local_taint
    if isinstance(expr, ast.JoinedStr):
        return any(
            _is_tainted_expr(v.value, local_taint)
            for v in expr.values
            if isinstance(v, ast.FormattedValue)
        )
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _is_tainted_expr(expr.left, local_taint) or _is_tainted_expr(expr.right, local_taint)
    if isinstance(expr, ast.Call):
        chain = _call_chain(expr)
        if chain in SOURCE_CALL_CHAINS:
            return True
        if chain == ("os", "path", "join"):
            return any(_is_tainted_expr(a, local_taint) for a in expr.args)
    return False


def _extract_guarded_var(test: ast.expr) -> str | None:
    """Recognize `not PATTERN.match(x)` / `not PATTERN.match(x or "")`."""
    if not (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)):
        return None
    call = test.operand
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)):
        return None
    if call.func.attr not in SANITIZER_METHODS or not call.args:
        return None
    arg0 = call.args[0]
    if isinstance(arg0, ast.Name):
        return arg0.id
    if isinstance(arg0, ast.BoolOp) and isinstance(arg0.op, ast.Or) and arg0.values:
        first = arg0.values[0]
        if isinstance(first, ast.Name):
            return first.id
    return None


def analyze_function(
    func_info: FunctionInfo, tainted_params: frozenset[str], project: Project
) -> tuple[list[dict], list[tuple[str, frozenset[str], int]]]:
    local_taint: set[str] = set(tainted_params)
    findings: list[dict] = []
    outgoing: list[tuple[str, frozenset[str], int]] = []

    def check_call(call_node: ast.Call) -> None:
        chain = _call_chain(call_node)

        for spec in SINK_SPECS:
            matched = ("chains" in spec and chain in spec["chains"]) or (
                "chain_suffix" in spec
                and len(chain) >= len(spec["chain_suffix"])
                and chain[-len(spec["chain_suffix"]):] == spec["chain_suffix"]
            )
            if not matched:
                continue
            requires_kwarg = spec.get("requires_kwarg")
            if requires_kwarg:
                kw_name, kw_val = requires_kwarg
                has_kw = any(
                    kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value == kw_val
                    for kw in call_node.keywords
                )
                if not has_kw:
                    continue
            idx = spec["arg_index"]
            if idx >= len(call_node.args):
                continue
            if _is_tainted_expr(call_node.args[idx], local_taint):
                findings.append(
                    {
                        "sink_id": spec["id"],
                        "function": func_info.qualname,
                        "lineno": call_node.lineno,
                        "snippet": ast.unparse(call_node),
                    }
                )

        callee_qualname = None
        if isinstance(call_node.func, ast.Name):
            name = call_node.func.id
            callee_qualname = func_info.import_map.get(name)
            if callee_qualname is None and f"{func_info.module}.{name}" in project.functions:
                callee_qualname = f"{func_info.module}.{name}"
        if callee_qualname is None or callee_qualname not in project.functions:
            return
        callee = project.functions[callee_qualname]
        tainted_param_names = {
            callee.param_names[i]
            for i, arg_expr in enumerate(call_node.args)
            if i < len(callee.param_names) and _is_tainted_expr(arg_expr, local_taint)
        }
        if tainted_param_names:
            outgoing.append((callee_qualname, frozenset(tainted_param_names), call_node.lineno))

    def scan_calls_in(expr: ast.expr | None) -> None:
        if expr is None:
            return
        for node in ast.walk(expr):
            if isinstance(node, ast.Call):
                check_call(node)

    def process_block(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                if _is_tainted_expr(stmt.value, local_taint):
                    local_taint.add(stmt.targets[0].id)

            if isinstance(stmt, ast.If):
                guarded_var = _extract_guarded_var(stmt.test)
                if (
                    guarded_var
                    and guarded_var in local_taint
                    and any(isinstance(s, (ast.Return, ast.Raise)) for s in stmt.body)
                ):
                    local_taint.discard(guarded_var)
                scan_calls_in(stmt.test)
                process_block(stmt.body)
                process_block(stmt.orelse)
                continue
            if isinstance(stmt, (ast.For, ast.While)):
                scan_calls_in(getattr(stmt, "iter", None))
                scan_calls_in(getattr(stmt, "test", None))
                process_block(stmt.body)
                process_block(stmt.orelse)
                continue
            if isinstance(stmt, ast.With):
                for item in stmt.items:
                    scan_calls_in(item.context_expr)
                process_block(stmt.body)
                continue
            if isinstance(stmt, ast.Try):
                process_block(stmt.body)
                for handler in stmt.handlers:
                    process_block(handler.body)
                process_block(stmt.orelse)
                process_block(stmt.finalbody)
                continue

            for node in ast.walk(stmt):
                if isinstance(node, ast.Call):
                    check_call(node)

    process_block(func_info.node.body)
    return findings, outgoing


def find_findings(project: Project) -> list[dict]:
    findings: list[dict] = []
    visited: set[tuple[str, frozenset[str]]] = set()
    queue: deque[tuple[FunctionInfo, frozenset[str], list[str]]] = deque()
    for info in project.functions.values():
        queue.append((info, frozenset(), []))

    while queue:
        info, tainted_params, path = queue.popleft()
        key = (info.qualname, tainted_params)
        if key in visited or len(path) > MAX_DEPTH:
            continue
        visited.add(key)

        local_findings, outgoing = analyze_function(info, tainted_params, project)
        for item in local_findings:
            item["chain"] = path + [info.qualname]
            findings.append(item)

        for callee_qualname, callee_tainted_params, _lineno in outgoing:
            callee = project.functions.get(callee_qualname)
            if callee is None:
                continue
            queue.append((callee, callee_tainted_params, path + [info.qualname]))

    return findings
