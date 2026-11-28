"""Check that dict-literal keys and call keyword arguments are alphabetical.

Usage: python scripts/check_sorted.py [--fix] [PATH ...]   (default: ".")

Checked:
  * dict literals whose keys are all string constants (and have no ** spread)
  * calls whose keyword arguments have no ** spread
  * function signatures: the parameters with defaults, and the keyword-only
    ones, each as a group (required positional parameters keep their order)

Opt out where order is meaningful by putting `# unsorted` as a comment on the
line where the dict, call or `def` starts, e.g. `payload = {  # unsorted`.

--fix reorders dict keys and call keyword arguments in place. Nodes containing
comments are never rewritten (a comment cannot be moved safely), and
signatures are never rewritten (a caller may pass defaulted parameters by
position); both are reported to fix by hand.

Exits 1 and prints file:line for each violation that remains.
"""

import ast
import sys
import tokenize
from pathlib import Path

OPT_OUT = "unsorted"
SKIP_DIRS = {".venv", "venv", "__pycache__", "node_modules", ".git"}


def _comment_lines(path: Path) -> list[tuple[int, str]]:
    with tokenize.open(path) as handle:
        return [
            (token.start[0], token.string)
            for token in tokenize.generate_tokens(handle.readline)
            if token.type == tokenize.COMMENT
        ]


def _parameter_groups(args: ast.arguments):
    """Yield (kind, params) for each group of a signature that may be sorted.

    Required positional parameters keep their order (callers pass them by
    position), so only the defaulted ones are compared, plus keyword-only ones.
    """
    positional = args.posonlyargs + args.args
    defaulted = positional[len(positional) - len(args.defaults) :]
    yield "parameters with defaults", defaulted
    yield "keyword-only parameters", args.kwonlyargs


def _unsorted_nodes(tree: ast.AST, opted_out: set[int]):
    """Yield (node, kind, names, elements) for each out-of-order node."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            if not all(
                isinstance(key, ast.Constant) and isinstance(key.value, str)
                for key in node.keys
            ):
                continue
            kind = "dict keys"
            names = [key.value for key in node.keys]
            elements = list(zip(node.keys, node.values))
            spans = [(key, value) for key, value in elements]
        elif isinstance(node, ast.Call):
            if not node.keywords or any(kw.arg is None for kw in node.keywords):
                continue
            kind = "keyword arguments"
            names = [kw.arg for kw in node.keywords]
            spans = [(kw, kw) for kw in node.keywords]
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if node.lineno in opted_out:
                continue
            for kind, params in _parameter_groups(node.args):
                names = [param.arg for param in params]
                if len(names) >= 2 and names != sorted(names):
                    yield node, kind, names, None
            continue
        else:
            continue

        if len(names) < 2 or node.lineno in opted_out or names == sorted(names):
            continue
        yield node, kind, names, spans


def _offsets(source: bytes) -> list[int]:
    starts, total = [], 0
    for line in source.splitlines(keepends=True):
        starts.append(total)
        total += len(line)
    return starts


def _paren_depth(text: bytes) -> int:
    """Net open brackets in `text`, ignoring brackets inside strings."""
    depth = 0
    lines = iter(text.decode("utf-8").splitlines(keepends=True))
    try:
        for token in tokenize.generate_tokens(lambda: next(lines, "")):
            if token.type == tokenize.OP:
                depth += token.string in "([{"
                depth -= token.string in ")]}"
    except (tokenize.TokenError, IndentationError):
        pass  # unterminated brackets are exactly what we are measuring
    return depth


def _close_parens(raw: bytes, begin: int, end: int, limit: int) -> int:
    """Extend `end` over closing parens that the AST span leaves out.

    The AST excludes the parentheses around a parenthesised expression, so
    `"key": ("a" "b")` would otherwise be cut before its final `)`.
    """
    while _paren_depth(raw[begin:end]) > 0 and end < limit:
        close = raw.find(b")", end, limit)
        if close == -1:
            break
        end = close + 1
    return end


def _fix_source(path: Path, source: str, comments, opted_out) -> tuple[str, list[str]]:
    """One pass of non-overlapping fixes. Returns (new_source, manual_problems)."""
    tree = ast.parse(source, filename=str(path))
    raw = source.encode("utf-8")
    starts = _offsets(raw)
    comment_rows = [row for row, _ in comments]
    edits, taken, manual = [], [], []

    def pos(line: int, col: int) -> int:
        return starts[line - 1] + col

    for node, kind, names, spans in _unsorted_nodes(tree, opted_out):
        if spans is None:
            manual.append(
                f"{path}:{node.lineno}: {kind} not alphabetical; reorder by hand "
                "after checking no caller passes them positionally "
                f"(expected: {', '.join(sorted(names))})"
            )
            continue
        lo, hi = node.lineno, node.end_lineno
        if any(lo <= row <= hi for row in comment_rows):
            manual.append(
                f"{path}:{node.lineno}: {kind} not alphabetical and contains "
                "comments; fix by hand or mark `# unsorted`"
            )
            continue
        begin, end = pos(lo, node.col_offset), pos(hi, node.end_col_offset)
        if any(begin < b_end and b_begin < end for b_begin, b_end in taken):
            continue  # nested in / around an edit this pass; next pass gets it
        taken.append((begin, end))

        slots = []
        for first, last in spans:
            slot_begin = pos(first.lineno, first.col_offset)
            slot_end = _close_parens(
                raw, slot_begin, pos(last.end_lineno, last.end_col_offset), end
            )
            slots.append((slot_begin, slot_end))
        order = sorted(range(len(names)), key=lambda i: names[i])
        for slot, source_index in zip(slots, order):
            text = raw[slots[source_index][0] : slots[source_index][1]]
            edits.append((slot[0], slot[1], text))

    for begin, end, text in sorted(edits, reverse=True):
        raw = raw[:begin] + text + raw[end:]
    return raw.decode("utf-8"), manual


def check_file(path: Path, fix: bool = False) -> list[str]:
    # Decode bytes directly so CRLF line endings survive a --fix rewrite.
    source = path.read_bytes().decode("utf-8-sig")
    comments = _comment_lines(path)
    opted_out = {row for row, text in comments if OPT_OUT in text}

    if fix:
        manual: list[str] = []
        changed = False
        for _ in range(10):  # nested violations need extra passes
            new_source, manual = _fix_source(path, source, comments, opted_out)
            if new_source == source:
                break
            ast.parse(new_source, filename=str(path))  # refuse to write broken code
            source, changed = new_source, True
            # Edits keep line counts stable, so comment rows remain valid.
        if changed:
            had_bom = path.read_bytes().startswith(b"\xef\xbb\xbf")
            path.write_bytes((b"\xef\xbb\xbf" if had_bom else b"") + source.encode())
        return manual

    tree = ast.parse(source, filename=str(path))
    return [
        f"{path}:{node.lineno}: {kind} not alphabetical; "
        f"expected order: {', '.join(sorted(names))}"
        for node, kind, names, _ in _unsorted_nodes(tree, opted_out)
    ]


def python_files(roots: list[str]):
    for root in roots:
        root_path = Path(root)
        if root_path.is_file():
            yield root_path
            continue
        for path in sorted(root_path.rglob("*.py")):
            if not SKIP_DIRS.intersection(path.parts):
                yield path


def main(argv: list[str]) -> int:
    fix = "--fix" in argv
    roots = [arg for arg in argv if arg != "--fix"] or ["."]
    problems = []
    for path in python_files(roots):
        problems.extend(check_file(path, fix=fix))
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
