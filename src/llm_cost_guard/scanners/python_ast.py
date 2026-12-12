"""Python AST analyzer for LLM loops, missing limits, timeouts, retries, and costly models."""

from __future__ import annotations

import ast

from ..config import GuardConfig, is_line_suppressed
from ..models import lookup_model
from ..rules import Finding, Severity

LLM_CALL_ATTR_CHAINS: tuple[tuple[str, ...], ...] = (
    ("completions", "create"),
    ("responses", "create"),
    ("messages", "create"),
    ("models", "generate_content"),
    ("generate_content",),
    ("generate_content_async",),
    ("generate_text",),
    ("chat", "invoke"),
    ("llm", "invoke"),
    ("chain", "invoke"),
)

LLM_STANDALONE_NAMES: frozenset[str] = frozenset(
    {"completion", "acompletion", "generate_content", "generate_text"}
)

LLM_CLIENT_CLASSES: frozenset[str] = frozenset(
    {"OpenAI", "AsyncOpenAI", "Anthropic", "AsyncAnthropic", "ChatOpenAI", "ChatAnthropic"}
)

MAX_TOKEN_KWS: frozenset[str] = frozenset(
    {"max_tokens", "max_completion_tokens", "max_output_tokens", "max_new_tokens"}
)

TIMEOUT_KWS: frozenset[str] = frozenset({"timeout", "request_timeout"})


def _attr_chain(node: ast.AST) -> tuple[str, ...]:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return tuple(parts)


def _is_llm_inference_call(node: ast.Call) -> bool:
    chain = _attr_chain(node.func)
    if not chain:
        return False
    if len(chain) == 1 and chain[0] in LLM_STANDALONE_NAMES:
        return True
    for suffix in LLM_CALL_ATTR_CHAINS:
        if len(chain) >= len(suffix) and chain[-len(suffix) :] == suffix:
            return True
    # Catch generic `.invoke(` / `.ainvoke(` when receiver looks like an LLM/agent/model
    if chain[-1] in {"invoke", "ainvoke", "stream", "astream"} and len(chain) >= 2:
        receiver = chain[-2].lower()
        if any(
            hint in receiver
            for hint in ("llm", "model", "chat", "agent", "openai", "gemini", "claude")
        ):
            return True
    return False


def _is_llm_client_init(node: ast.Call) -> bool:
    chain = _attr_chain(node.func)
    return bool(chain) and chain[-1] in LLM_CLIENT_CLASSES


def _has_keyword(node: ast.Call, names: frozenset[str]) -> bool:
    return any(kw.arg in names for kw in node.keywords if kw.arg)


def _get_keyword_str(node: ast.Call, name: str) -> str | None:
    for kw in node.keywords:
        if (
            kw.arg == name
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            return kw.value.value
    return None


def _get_keyword_int(node: ast.Call, name: str) -> int | None:
    for kw in node.keywords:
        if (
            kw.arg == name
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, int)
        ):
            return kw.value.value
    return None


def _loop_has_break_or_limit(loop_node: ast.AST) -> bool:
    """Heuristic: check if a while loop contains an explicit break or iteration counter."""
    if isinstance(loop_node, ast.For):
        # Bounded range(N) with small N <= 10 is intentionally bounded
        if (
            isinstance(loop_node.iter, ast.Call)
            and isinstance(loop_node.iter.func, ast.Name)
            and loop_node.iter.func.id == "range"
            and len(loop_node.iter.args) == 1
            and isinstance(loop_node.iter.args[0], ast.Constant)
            and isinstance(loop_node.iter.args[0].value, int)
            and loop_node.iter.args[0].value <= 10
        ):
            return True
        return False

    if isinstance(loop_node, ast.While):
        # `while True` without break is always unbounded; with break still risky if no counter
        has_break = any(isinstance(child, ast.Break) for child in ast.walk(loop_node))
        return (
            not (
                isinstance(loop_node.test, ast.Constant)
                and loop_node.test.value is True
                and not has_break
            )
            and False
        )
    return False


class _PythonGuardVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: list[str], cfg: GuardConfig) -> None:
        self.file_path = file_path
        self.lines = lines
        self.cfg = cfg
        self.loop_stack: list[ast.AST] = []
        self.findings: list[Finding] = []

    def _emit(self, rule_id: str, severity: Severity, line: int, msg: str, suggestion: str) -> None:
        if rule_id in self.cfg.disabled_rules:
            return
        if is_line_suppressed(self.lines, line, rule_id):
            return
        snippet = self.lines[line - 1].strip()[:120] if 0 < line <= len(self.lines) else ""
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                file_path=self.file_path,
                line=line,
                message=msg,
                snippet=snippet,
                suggestion=suggestion,
            )
        )

    def visit_For(self, node: ast.For) -> None:
        self.loop_stack.append(node)
        self.generic_visit(node)
        self.loop_stack.pop()

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.loop_stack.append(node)
        self.generic_visit(node)
        self.loop_stack.pop()

    def visit_While(self, node: ast.While) -> None:
        self.loop_stack.append(node)
        self.generic_visit(node)
        self.loop_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_retry_decorators(node.decorator_list)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_retry_decorators(node.decorator_list)
        self.generic_visit(node)

    def _check_retry_decorators(self, decorators: list[ast.expr]) -> None:
        for dec in decorators:
            if isinstance(dec, ast.Call):
                chain = _attr_chain(dec.func)
                if chain and chain[-1] == "retry":
                    has_stop = any(
                        kw.arg in {"stop", "max_attempts", "tries"} for kw in dec.keywords
                    )
                    if not has_stop:
                        self._emit(
                            "LCG005",
                            Severity.HIGH,
                            dec.lineno,
                            (
                                "Retry decorator has no stop/max_attempts bound "
                                "(risks infinite LLM spend)."
                            ),
                            "Add stop=stop_after_attempt(3) or max_attempts=3.",
                        )
            elif isinstance(dec, ast.Name) and dec.id == "retry":
                self._emit(
                    "LCG005",
                    Severity.HIGH,
                    dec.lineno,
                    "Bare @retry decorator without max_attempts bound.",
                    "Specify a bounded retry count (<=3) and exponential backoff.",
                )

    def visit_Call(self, node: ast.Call) -> None:
        if _is_llm_client_init(node):
            if not _has_keyword(node, TIMEOUT_KWS):
                self._emit(
                    "LCG004",
                    Severity.MEDIUM,
                    node.lineno,
                    (
                        f"LLM client `{_attr_chain(node.func)[-1]}` "
                        "initialized without explicit timeout."
                    ),
                    "Pass timeout=30.0 (or request_timeout=30) to prevent hung workers.",
                )
            max_retries = _get_keyword_int(node, "max_retries")
            if max_retries is not None and max_retries > self.cfg.max_allowed_retries:
                self._emit(
                    "LCG005",
                    Severity.HIGH,
                    node.lineno,
                    (
                        f"LLM client max_retries={max_retries} exceeds safe limit "
                        f"({self.cfg.max_allowed_retries})."
                    ),
                    f"Lower max_retries to <= {self.cfg.max_allowed_retries}.",
                )

        if _is_llm_inference_call(node):
            if self.loop_stack and not _loop_has_break_or_limit(self.loop_stack[-1]):
                self._emit(
                    "LCG002",
                    Severity.HIGH,
                    node.lineno,
                    "LLM API call inside loop without bounded iteration or budget guard.",
                    "Batch prompts, cap loop iterations, or enforce a per-run token budget.",
                )

            if not _has_keyword(node, MAX_TOKEN_KWS):
                self._emit(
                    "LCG003",
                    Severity.MEDIUM,
                    node.lineno,
                    "LLM inference call omits max_tokens / max_output_tokens.",
                    "Set max_tokens (or max_output_tokens) to cap worst-case response cost.",
                )

            model_name = _get_keyword_str(node, "model") or _get_keyword_str(node, "model_name")
            if model_name and self.cfg.flag_flagship_models:
                pricing = lookup_model(model_name)
                if pricing and pricing.tier == "flagship":
                    self._emit(
                        "LCG006",
                        Severity.HIGH,
                        node.lineno,
                        (
                            f"Flagship model `{model_name}` detected "
                            f"(~${pricing.input_per_1m}/1M in, ${pricing.output_per_1m}/1M out)."
                        ),
                        "Confirm flagship reasoning is needed; otherwise use a mini/flash tier.",
                    )

        self.generic_visit(node)


def scan_python_source(file_path: str, content: str, cfg: GuardConfig) -> list[Finding]:
    """Parse Python source via AST and return LLM cost/loop guardrail findings."""
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return []
    visitor = _PythonGuardVisitor(file_path, content.splitlines(), cfg)
    visitor.visit(tree)
    return visitor.findings
