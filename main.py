from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Optional, Tuple, Dict, Any
import re
import json

app = FastAPI(
    title="ABAP Literal Scanner (Strings & Templates)"
)

# ----------------------------
# Regexes / Parsers
# ----------------------------

# ABAP full-line comments start with * in column 1
FULL_LINE_COMMENT_RE = re.compile(r"^\s*\*")

# Match ABAP single-quoted string literals including escaped quotes: 'Don''t'
STRING_LITERAL_RE = re.compile(r"'(?:[^']|'')*'")

# Match ABAP string templates on a single line: |...|
# Best-effort; multiline templates not handled
STRING_TEMPLATE_RE = re.compile(r"\|(?:[^|]|\\\|)*\|")


def strip_inline_comment(line: str) -> str:
    """
    Remove ABAP inline comment part starting at first unquoted double quote (").
    ABAP comments start with " anywhere in a line.
    We treat " as comment start unless it's inside a string template |...|
    or single-quoted string.
    """
    in_single = False
    in_template = False
    i = 0

    while i < len(line):
        ch = line[i]

        # Toggle single-quoted string mode (with ABAP escaping '')
        if not in_template and ch == "'":
            if in_single and i + 1 < len(line) and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
            i += 1
            continue

        # Toggle template mode
        if not in_single and ch == "|":
            in_template = not in_template
            i += 1
            continue

        # Inline comment begins
        if not in_single and not in_template and ch == '"':
            return line[:i]

        i += 1

    return line


def classify_suggestion(code_line: str) -> str:
    """
    Lightweight heuristic to suggest remediation.
    Extend as needed.
    """
    u = code_line.upper()

    if "MESSAGE " in u:
        return "Consider moving text to Message Class (SE91) and use MESSAGE s###(ZMSG)."

    if any(k in u for k in [
        "WRITE:", "ULINE", "SELECTION-SCREEN", "PARAMETERS",
        "SELECT-OPTIONS", "AS LISTBOX", "AS CHECKBOX"
    ]):
        return "Consider moving text to TEXT element (TEXT-###) for translation."

    if any(k in u for k in [
        "CL_GUI_ALV_GRID", "SET_TABLE_FOR_FIRST_DISPLAY",
        "LVC_T_FCAT", "REUSE_ALV"
    ]):
        return "Likely UI/ALV text; consider TEXT element or OTR if reused broadly."

    return "Review: if user-facing, move to TEXT element/OTR; if technical constant, keep as CONSTANTS."


def snippet_at(text: str, start: int, end: int) -> str:
    s = max(0, start - 60)
    e = min(len(text), end + 60)
    return text[s:e].replace("\n", "\\n")


def extract_literals_with_spans(line: str) -> List[Tuple[int, int, str, str]]:
    """
    Returns list of tuples:
    (start_col0, end_col0, kind, literal)
    kind: "string_literal" | "string_template"
    """
    results: List[Tuple[int, int, str, str]] = []

    # 1) Templates first
    for m in STRING_TEMPLATE_RE.finditer(line):
        results.append((m.start(), m.end(), "string_template", m.group(0)))

    # 2) Blank out template regions before scanning single-quoted literals
    scrub = list(line)
    for m in STRING_TEMPLATE_RE.finditer(line):
        for i in range(m.start(), m.end()):
            scrub[i] = " "
    scrubbed = "".join(scrub)

    for m in STRING_LITERAL_RE.finditer(scrubbed):
        results.append((m.start(), m.end(), "string_literal", m.group(0)))

    results.sort(key=lambda x: x[0])
    return results


def _add_hit(
    hits: List[dict],
    span: Tuple[int, int],
    kind: str,
    literal: str,
    src: str,
    line: int,
    col: int,
    context: str,
    suggestion: str
):
    ambiguous = False
    if kind == "string_template" and "{" in literal:
        # template expressions often require human review
        ambiguous = True

    meta = {
        "table": "None",
        "target_type": "StringTemplate" if kind == "string_template" else "StringLiteral",
        "target_name": literal,
        "start_char_in_unit": span[0],
        "end_char_in_unit": span[1],
        "used_fields": [],
        "ambiguous": ambiguous,
        "suggested_statement": suggestion,
        "suggested_fields": None,
        "line": line,
        "col": col,
        "context": context,
        "snippet": snippet_at(src, span[0], span[1]),
    }

    hits.append(meta)


def find_abap_literals(txt: str) -> List[dict]:
    """
    Scan ABAP code and return list of findings
    in the same "hit dict" style.
    """
    if not txt:
        return []

    findings: List[dict] = []

    lines = txt.splitlines(keepends=True)
    offset = 0
    line_no = 0

    for raw in lines:
        line_no += 1
        raw_no_nl = raw[:-1] if raw.endswith("\n") else raw

        # Full-line comment skip
        if FULL_LINE_COMMENT_RE.match(raw_no_nl):
            offset += len(raw)
            continue

        # Strip inline comment safely
        code_line = strip_inline_comment(raw_no_nl).rstrip()

        if not code_line.strip():
            offset += len(raw)
            continue

        matches = extract_literals_with_spans(code_line)

        if not matches:
            offset += len(raw)
            continue

        suggestion = classify_suggestion(code_line)
        context = code_line.strip()

        for start0, end0, kind, literal in matches:
            start_abs = offset + start0
            end_abs = offset + end0
            col_1_based = start0 + 1

            _add_hit(
                findings,
                (start_abs, end_abs),
                kind=kind,
                literal=literal,
                src=txt,
                line=line_no,
                col=col_1_based,
                context=context,
                suggestion=suggestion
            )

        offset += len(raw)

    return findings


# ----------------------------
# Models
# ----------------------------

class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = None
    class_implementation: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    code: Optional[str] = ""


# ----------------------------
# API
# ----------------------------

@app.post("/scan-abap-literals")
def scan_abap_literals(units: List[Unit]):
    """
    Input: list of ABAP 'units' (programs/includes/fragments) with code.
    Output: same structure with appended 'abap_literal_usage' list of findings.
    """
    results = []

    for u in units:
        src = u.code or ""
        hits = find_abap_literals(src)

        obj = json.loads(u.model_dump_json())
        obj["abap_literal_usage"] = hits
        results.append(obj)

    return results