#!/usr/bin/env python3
"""SovietOS Assembler (sasm).

A two-pass assembler for the custom sasm language.
"""

from __future__ import annotations

import argparse
import dataclasses
import pathlib
import re
import sys
from typing import Iterable


@dataclasses.dataclass
class LineInfo:
    path: pathlib.Path
    line_no: int
    text: str

    @property
    def display(self) -> str:
        return f"{self.path}:{self.line_no}"


class AsmError(Exception):
    def __init__(self, msg: str, line: LineInfo | None = None):
        super().__init__(msg)
        self.msg = msg
        self.line = line

    def __str__(self) -> str:
        if self.line:
            return f"[ERROR] line {self.line.line_no}: {self.msg}"
        return f"[ERROR] {self.msg}"


class AsmWarning:
    def __init__(self, msg: str, line: LineInfo | None = None):
        self.msg = msg
        self.line = line

    def __str__(self) -> str:
        if self.line:
            return f"[WARNING] line {self.line.line_no}: {self.msg}"
        return f"[WARNING] {self.msg}"


@dataclasses.dataclass
class Statement:
    kind: str
    line: LineInfo
    label: str | None = None
    directive: str | None = None
    args: list[str] | None = None
    mnemonic: str | None = None
    operands: list[str] | None = None
    times_count: str | None = None
    times_payload: str | None = None
    bits: int = 16
    global_label: str | None = None


@dataclasses.dataclass
class Register:
    name: str
    code: int
    size: int
    kind: str = "gpr"


REGISTERS: dict[str, Register] = {}


def _add_reg(name: str, code: int, size: int, kind: str = "gpr") -> None:
    REGISTERS[name] = Register(name, code, size, kind)


for idx, name in enumerate(["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]):
    _add_reg(name, idx, 8)
for idx, name in enumerate(["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]):
    _add_reg(name, idx, 16)
for idx, name in enumerate(["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]):
    _add_reg(name, idx, 32)

for idx, name in enumerate(["es", "cs", "ss", "ds", "fs", "gs"]):
    _add_reg(name, idx, 16, "sreg")

for idx, name in enumerate(["cr0", "cr1", "cr2", "cr3", "cr4"]):
    _add_reg(name, idx, 32, "creg")


@dataclasses.dataclass
class OperandReg:
    reg: Register


@dataclasses.dataclass
class OperandImm:
    expr: str
    forced: bool


@dataclasses.dataclass
class OperandMem:
    raw: str
    base: Register | None
    index: Register | None
    scale: int
    disp: str | None


Operand = OperandReg | OperandImm | OperandMem


IDENT_RE = re.compile(r"[A-Za-z_\.][A-Za-z0-9_\.]*")
LABEL_RE = re.compile(r"^([A-Za-z_\.][A-Za-z0-9_\.]*)\s*:")


def strip_comment(line: str) -> str:
    in_str = False
    out = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == '"':
            in_str = not in_str
            out.append(ch)
            i += 1
            continue
        if not in_str and i + 1 < len(line) and line[i : i + 2] == ";;":
            break
        out.append(ch)
        i += 1
    return "".join(out).rstrip()


def split_args(text: str, sep: str = ",") -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == '"':
            in_str = not in_str
            cur.append(ch)
        elif not in_str and ch == "[":
            depth += 1
            cur.append(ch)
        elif not in_str and ch == "]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif not in_str and depth == 0 and text.startswith(sep, i):
            items.append("".join(cur).strip())
            cur = []
            i += len(sep)
            continue
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def is_string_literal(value: str) -> bool:
    return len(value) >= 2 and value[0] == '"' and value[-1] == '"'


def decode_string_literal(value: str) -> bytes:
    body = value[1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt == "n":
                out.append(0x0A)
            elif nxt == "r":
                out.append(0x0D)
            elif nxt == "t":
                out.append(0x09)
            elif nxt == "0":
                out.append(0x00)
            elif nxt == "\\":
                out.append(0x5C)
            elif nxt == '"':
                out.append(0x22)
            else:
                out.append(ord(nxt))
            i += 2
            continue
        out.append(ord(ch))
        i += 1
    return bytes(out)


class ExprEvaluator:
    TOKEN_RE = re.compile(
        r"\s*(<<|>>|\+|-|\*|/|%|\(|\)|\||&|\^|0x[0-9A-Fa-f]+|0b[01]+|0o[0-7]+|[0-9]+|[A-Za-z_\.][A-Za-z0-9_\.]*)"
    )
    PRECEDENCE = {
        "u+": 7,
        "u-": 7,
        "*": 6,
        "/": 6,
        "%": 6,
        "+": 5,
        "-": 5,
        "<<": 4,
        ">>": 4,
        "&": 3,
        "^": 2,
        "|": 1,
    }

    def __init__(
        self,
        symbols: dict[str, int],
        constants: dict[str, int],
        referenced: set[str],
        allow_undefined: bool,
        line: LineInfo,
        global_label: str | None,
    ):
        self.symbols = symbols
        self.constants = constants
        self.referenced = referenced
        self.allow_undefined = allow_undefined
        self.line = line
        self.global_label = global_label

    def eval(self, expr: str) -> int:
        expr = expr.replace("#", "")
        if not expr.strip():
            raise AsmError("empty expression", self.line)
        tokens = self._tokenize(expr)
        rpn = self._to_rpn(tokens)
        return self._eval_rpn(rpn)

    def _tokenize(self, expr: str) -> list[str]:
        pos = 0
        tokens: list[str] = []
        while pos < len(expr):
            m = self.TOKEN_RE.match(expr, pos)
            if not m:
                raise AsmError(f"invalid token in expression: {expr[pos:]!r}", self.line)
            tok = m.group(1)
            tokens.append(tok)
            pos = m.end()
        return tokens

    def _to_rpn(self, tokens: list[str]) -> list[str]:
        out: list[str] = []
        ops: list[str] = []
        prev: str | None = None
        for tok in tokens:
            if tok in {"+", "-"} and (prev is None or prev in self.PRECEDENCE or prev == "("):
                tok = "u+" if tok == "+" else "u-"
            if tok == "(":
                ops.append(tok)
            elif tok == ")":
                while ops and ops[-1] != "(":
                    out.append(ops.pop())
                if not ops:
                    raise AsmError("mismatched parentheses", self.line)
                ops.pop()
            elif tok in self.PRECEDENCE:
                while ops and ops[-1] in self.PRECEDENCE and self.PRECEDENCE[ops[-1]] >= self.PRECEDENCE[tok]:
                    out.append(ops.pop())
                ops.append(tok)
            else:
                out.append(tok)
            prev = tok
        while ops:
            op = ops.pop()
            if op == "(":
                raise AsmError("mismatched parentheses", self.line)
            out.append(op)
        return out

    def _resolve_ident(self, token: str) -> int:
        ident = token
        if ident.startswith(".") and self.global_label:
            ident = f"{self.global_label}{ident}"
        if ident in self.constants:
            return self.constants[ident]
        if ident in self.symbols:
            self.referenced.add(ident)
            return self.symbols[ident]
        if self.allow_undefined:
            return 0
        raise AsmError(f'undefined label "{token}"', self.line)

    def _eval_rpn(self, rpn: list[str]) -> int:
        stack: list[int] = []
        for tok in rpn:
            if tok in self.PRECEDENCE:
                if tok in {"u+", "u-"}:
                    if not stack:
                        raise AsmError("invalid unary operation", self.line)
                    val = stack.pop()
                    stack.append(val if tok == "u+" else -val)
                    continue
                if len(stack) < 2:
                    raise AsmError("invalid binary operation", self.line)
                b = stack.pop()
                a = stack.pop()
                if tok == "+":
                    stack.append(a + b)
                elif tok == "-":
                    stack.append(a - b)
                elif tok == "*":
                    stack.append(a * b)
                elif tok == "/":
                    if b == 0:
                        raise AsmError("division by zero", self.line)
                    stack.append(a // b)
                elif tok == "%":
                    if b == 0:
                        raise AsmError("modulo by zero", self.line)
                    stack.append(a % b)
                elif tok == "<<":
                    stack.append(a << b)
                elif tok == ">>":
                    stack.append(a >> b)
                elif tok == "&":
                    stack.append(a & b)
                elif tok == "^":
                    stack.append(a ^ b)
                elif tok == "|":
                    stack.append(a | b)
                else:
                    raise AsmError(f"unsupported operator {tok}", self.line)
                continue
            if re.fullmatch(r"0x[0-9A-Fa-f]+", tok):
                stack.append(int(tok, 16))
            elif re.fullmatch(r"0b[01]+", tok):
                stack.append(int(tok, 2))
            elif re.fullmatch(r"0o[0-7]+", tok):
                stack.append(int(tok, 8))
            elif tok.isdigit():
                stack.append(int(tok, 10))
            else:
                stack.append(self._resolve_ident(tok))
        if len(stack) != 1:
            raise AsmError("invalid expression", self.line)
        return stack[0]


def parse_memory(expr: str, line: LineInfo) -> OperandMem:
    body = expr.strip()[1:-1].strip()
    if not body:
        raise AsmError("empty memory operand", line)

    tokens = re.split(r"\s*\+\s*", body.replace("-", "+ -"))
    base: Register | None = None
    index: Register | None = None
    scale = 1
    disp_parts: list[str] = []

    for raw in tokens:
        term = raw.strip()
        if not term:
            continue
        neg = False
        while term.startswith("-"):
            neg = not neg
            term = term[1:].strip()
        if not term:
            continue
        if "*" in term:
            l, r = [x.strip() for x in term.split("*", 1)]
            if l.startswith("%"):
                reg_name = l[1:].lower()
                scl_expr = r
            else:
                reg_name = r[1:].lower() if r.startswith("%") else ""
                scl_expr = l
            if reg_name not in REGISTERS:
                raise AsmError(f"invalid index register in memory operand: {reg_name}", line)
            reg = REGISTERS[reg_name]
            if reg.kind != "gpr":
                raise AsmError("only GPR registers can be memory index", line)
            if index is not None:
                raise AsmError("multiple index registers in memory operand", line)
            try:
                scl = int(scl_expr.replace("#", ""), 0)
            except ValueError as exc:
                raise AsmError("scale must be numeric", line) from exc
            if scl not in {1, 2, 4, 8}:
                raise AsmError("scale must be one of 1,2,4,8", line)
            index = reg
            scale = scl
            if neg:
                raise AsmError("negative indexed term is not supported", line)
            continue

        if term.startswith("%"):
            reg_name = term[1:].lower()
            reg = REGISTERS.get(reg_name)
            if not reg or reg.kind != "gpr":
                raise AsmError(f"invalid register in memory operand: {term}", line)
            if base is None:
                base = reg
            elif index is None:
                index = reg
            else:
                raise AsmError("too many registers in memory operand", line)
            if neg:
                raise AsmError("negative register term is not supported", line)
            continue

        disp_parts.append(("-" if neg else "") + term)

    disp = " + ".join(part for part in disp_parts if part)
    if not disp:
        disp = None
    return OperandMem(raw=expr.strip(), base=base, index=index, scale=scale, disp=disp)


def parse_operand(text: str, line: LineInfo) -> Operand:
    t = text.strip()
    if not t:
        raise AsmError("empty operand", line)
    if t.startswith("%"):
        reg = REGISTERS.get(t[1:].lower())
        if not reg:
            raise AsmError(f"unknown register {t}", line)
        return OperandReg(reg)
    if t.startswith("[") and t.endswith("]"):
        return parse_memory(t, line)
    if t.startswith("#"):
        return OperandImm(expr=t[1:].strip(), forced=True)
    return OperandImm(expr=t, forced=False)


class Assembler:
    def __init__(self, include_paths: list[pathlib.Path], defines: dict[str, int], verbose: bool = False):
        self.include_paths = include_paths
        self.constants: dict[str, int] = dict(defines)
        self.symbols: dict[str, int] = {}
        self.symbol_line: dict[str, LineInfo] = {}
        self.referenced: set[str] = set()
        self.warnings: list[AsmWarning] = []
        self.verbose = verbose
        self.statements: list[Statement] = []
        self.origin = 0
        self.base_bits = 16
        self.listing: list[tuple[int, bytes, LineInfo]] = []

    def load(self, src: pathlib.Path) -> list[LineInfo]:
        visited: set[pathlib.Path] = set()
        return self._load_recursive(src.resolve(), visited)

    def _load_recursive(self, src: pathlib.Path, visited: set[pathlib.Path]) -> list[LineInfo]:
        if src in visited:
            raise AsmError(f"circular include detected: {src}")
        if not src.exists():
            raise AsmError(f"file not found: {src}")
        visited.add(src)
        lines: list[LineInfo] = []
        raw_lines = src.read_text(encoding="utf-8").splitlines()
        for idx, text in enumerate(raw_lines, 1):
            stripped = strip_comment(text)
            if not stripped.strip():
                continue
            include_match = re.match(r"^\s*\.include\s+\"([^\"]+)\"\s*$", stripped)
            if include_match:
                include_name = include_match.group(1)
                include_path = self._resolve_include(include_name, src.parent)
                lines.extend(self._load_recursive(include_path, visited))
            else:
                lines.append(LineInfo(path=src, line_no=idx, text=stripped))
        visited.remove(src)
        return lines

    def _resolve_include(self, name: str, current_dir: pathlib.Path) -> pathlib.Path:
        cand = (current_dir / name).resolve()
        if cand.exists():
            return cand
        for base in self.include_paths:
            cand = (base / name).resolve()
            if cand.exists():
                return cand
        raise AsmError(f"include file not found: {name}")

    def parse(self, lines: list[LineInfo]) -> None:
        bits = self.base_bits
        current_global: str | None = None
        for line in lines:
            rest = line.text.strip()
            while True:
                m = LABEL_RE.match(rest)
                if not m:
                    break
                raw_label = m.group(1)
                label = raw_label
                if raw_label.startswith("."):
                    if not current_global:
                        raise AsmError("local label without a global scope", line)
                    label = f"{current_global}{raw_label}"
                else:
                    current_global = raw_label
                self.statements.append(
                    Statement(kind="label", line=line, label=label, bits=bits, global_label=current_global)
                )
                rest = rest[m.end() :].strip()
                if not rest:
                    break
            if not rest:
                continue

            if rest.startswith("."):
                dname, dargs = self._split_head(rest)
                dname = dname.lower()
                if dname == ".bits":
                    if dargs.strip() not in {"16", "32"}:
                        raise AsmError(".bits expects 16 or 32", line)
                    bits = int(dargs.strip())
                if dname == ".times":
                    m = re.match(r"\s*(.+?)\s+(.+)$", dargs)
                    if not m:
                        raise AsmError(".times expects: .times <n> <statement>", line)
                    self.statements.append(
                        Statement(
                            kind="times",
                            line=line,
                            directive=dname,
                            times_count=m.group(1).strip(),
                            times_payload=m.group(2).strip(),
                            bits=bits,
                            global_label=current_global,
                        )
                    )
                else:
                    args = split_args(dargs)
                    self.statements.append(
                        Statement(
                            kind="directive",
                            line=line,
                            directive=dname,
                            args=args,
                            bits=bits,
                            global_label=current_global,
                        )
                    )
                continue

            mnem, optext = self._split_head(rest)
            ops = split_args(optext)
            self.statements.append(
                Statement(
                    kind="instruction",
                    line=line,
                    mnemonic=mnem.lower(),
                    operands=ops,
                    bits=bits,
                    global_label=current_global,
                )
            )

    @staticmethod
    def _split_head(text: str) -> tuple[str, str]:
        stripped = text.strip()
        if " " in stripped:
            h, tail = stripped.split(None, 1)
            return h, tail.strip()
        return stripped, ""

    def assemble(self, src: pathlib.Path) -> bytes:
        lines = self.load(src)
        self.parse(lines)
        self._pass1()
        blob = self._pass2()
        self._warn_unused_labels()
        return blob

    def _pass1(self) -> None:
        offset = 0
        origin = 0
        bits = self.base_bits
        for st in self.statements:
            bits = st.bits
            if st.kind == "label":
                if st.label in self.symbols:
                    raise AsmError(f'duplicate label "{st.label}"', st.line)
                self.symbols[st.label] = origin + offset
                self.symbol_line[st.label] = st.line
                continue
            if st.kind == "times":
                ev = ExprEvaluator(
                    self.symbols,
                    self.constants,
                    self.referenced,
                    allow_undefined=True,
                    line=st.line,
                    global_label=st.global_label,
                )
                count = ev.eval(st.times_count or "0")
                if count < 0:
                    raise AsmError(".times count must be >= 0", st.line)
                nested = self._statement_from_inline(st.times_payload or "", st)
                one = self._estimate_stmt_size(nested, bits, origin, offset)
                offset += one * count
                continue
            offset += self._estimate_stmt_size(st, bits, origin, offset)
            if st.kind == "directive" and st.directive == ".org":
                ev = ExprEvaluator(
                    self.symbols,
                    self.constants,
                    self.referenced,
                    allow_undefined=True,
                    line=st.line,
                    global_label=st.global_label,
                )
                target = ev.eval(st.args[0] if st.args else "0")
                origin = target - offset
        self.origin = origin

    def _estimate_stmt_size(self, st: Statement, bits: int, origin: int, offset: int) -> int:
        if st.kind == "instruction":
            return len(self._encode_instruction(st, bits, origin, offset, pass2=False))
        if st.kind != "directive":
            return 0
        d = st.directive
        args = st.args or []
        if d in {".section"}:
            return 0
        if d == ".bits":
            return 0
        if d == ".equ":
            name, expr = self._parse_equ_args(args, st.line)
            ev = ExprEvaluator(
                self.symbols,
                self.constants,
                self.referenced,
                allow_undefined=True,
                line=st.line,
                global_label=st.global_label,
            )
            self.constants[name] = ev.eval(expr)
            return 0
        if d == ".org":
            if len(args) != 1:
                raise AsmError(".org expects one argument", st.line)
            return 0
        if d == ".pad":
            if len(args) != 1:
                raise AsmError(".pad expects one argument", st.line)
            ev = ExprEvaluator(
                self.symbols,
                self.constants,
                self.referenced,
                allow_undefined=True,
                line=st.line,
                global_label=st.global_label,
            )
            target_off = ev.eval(args[0])
            if target_off < offset:
                raise AsmError(".pad target is behind current offset", st.line)
            return target_off - offset
        if d == ".db":
            return self._data_size(args, 1, st)
        if d == ".dw":
            return self._data_size(args, 2, st)
        if d == ".dd":
            return self._data_size(args, 4, st)
        raise AsmError(f"unknown directive {d}", st.line)

    def _data_size(self, args: list[str], unit: int, st: Statement) -> int:
        size = 0
        for arg in args:
            if is_string_literal(arg):
                if unit != 1:
                    raise AsmError("string literals are supported only in .db", st.line)
                size += len(decode_string_literal(arg))
            else:
                size += unit
        return size

    def _pass2(self) -> bytes:
        out = bytearray()
        bits = self.base_bits
        origin = self.origin
        for st in self.statements:
            bits = st.bits
            logical = origin + len(out)
            if st.kind == "label":
                continue
            if st.kind == "times":
                ev = ExprEvaluator(
                    self.symbols,
                    self.constants,
                    self.referenced,
                    allow_undefined=False,
                    line=st.line,
                    global_label=st.global_label,
                )
                count = ev.eval(st.times_count or "0")
                nested = self._statement_from_inline(st.times_payload or "", st)
                for _ in range(count):
                    code = self._emit_statement(nested, bits, origin + len(out), pass2=True)
                    out.extend(code)
                    if code:
                        self.listing.append((logical, code, st.line))
                        logical = origin + len(out)
                continue
            code = self._emit_statement(st, bits, logical, pass2=True)
            if st.kind == "directive" and st.directive == ".org":
                ev = ExprEvaluator(
                    self.symbols,
                    self.constants,
                    self.referenced,
                    allow_undefined=False,
                    line=st.line,
                    global_label=st.global_label,
                )
                target = ev.eval(st.args[0])
                origin = target - len(out)
            out.extend(code)
            if code:
                self.listing.append((logical, code, st.line))
        return bytes(out)

    def _statement_from_inline(self, payload: str, parent: Statement) -> Statement:
        line = parent.line
        if payload.startswith("."):
            dname, dargs = self._split_head(payload)
            return Statement(
                kind="directive",
                line=line,
                directive=dname.lower(),
                args=split_args(dargs),
                bits=parent.bits,
                global_label=parent.global_label,
            )
        mnem, optext = self._split_head(payload)
        return Statement(
            kind="instruction",
            line=line,
            mnemonic=mnem.lower(),
            operands=split_args(optext),
            bits=parent.bits,
            global_label=parent.global_label,
        )

    def _emit_statement(self, st: Statement, bits: int, logical: int, pass2: bool) -> bytes:
        if st.kind == "instruction":
            return self._encode_instruction(st, bits, self.origin, logical - self.origin, pass2)
        if st.kind != "directive":
            return b""

        d = st.directive
        args = st.args or []
        if d in {".section", ".bits", ".equ", ".org"}:
            if d == ".equ":
                name, expr = self._parse_equ_args(args, st.line)
                ev = ExprEvaluator(
                    self.symbols,
                    self.constants,
                    self.referenced,
                    allow_undefined=not pass2,
                    line=st.line,
                    global_label=st.global_label,
                )
                self.constants[name] = ev.eval(expr)
            return b""
        if d == ".pad":
            ev = ExprEvaluator(
                self.symbols,
                self.constants,
                self.referenced,
                allow_undefined=not pass2,
                line=st.line,
                global_label=st.global_label,
            )
            target_off = ev.eval(args[0])
            cur_off = logical - self.origin
            if target_off < cur_off:
                raise AsmError(".pad target is behind current offset", st.line)
            return bytes(target_off - cur_off)
        if d in {".db", ".dw", ".dd"}:
            unit = {".db": 1, ".dw": 2, ".dd": 4}[d]
            return self._emit_data(args, unit, st, pass2)
        raise AsmError(f"unknown directive {d}", st.line)

    def _emit_data(self, args: list[str], unit: int, st: Statement, pass2: bool) -> bytes:
        out = bytearray()
        ev = ExprEvaluator(
            self.symbols,
            self.constants,
            self.referenced,
            allow_undefined=not pass2,
            line=st.line,
            global_label=st.global_label,
        )
        for arg in args:
            if is_string_literal(arg):
                if unit != 1:
                    raise AsmError("string literals are supported only in .db", st.line)
                out.extend(decode_string_literal(arg))
                continue
            val = ev.eval(arg)
            self._check_range(val, unit * 8, st.line)
            out.extend(int(val & ((1 << (unit * 8)) - 1)).to_bytes(unit, "little", signed=False))
        return bytes(out)

    def _parse_equ_args(self, args: list[str], line: LineInfo) -> tuple[str, str]:
        if len(args) >= 2:
            return args[0].strip(), args[1].strip()
        if len(args) == 1:
            parts = args[0].strip().split(None, 1)
            if len(parts) == 2:
                return parts[0].strip(), parts[1].strip()
        raise AsmError(".equ expects: .equ <name> <value>", line)

    def _check_range(self, value: int, bits: int, line: LineInfo) -> None:
        max_unsigned = (1 << bits) - 1
        min_signed = -(1 << (bits - 1))
        max_signed = (1 << (bits - 1)) - 1
        if min_signed <= value <= max_unsigned:
            return
        raise AsmError(f"value #{hex(value)} exceeds {bits}-bit range", line)

    def _resolve_expr(self, expr: str, line: LineInfo, global_label: str | None, pass2: bool) -> int:
        ev = ExprEvaluator(
            self.symbols,
            self.constants,
            self.referenced,
            allow_undefined=not pass2,
            line=line,
            global_label=global_label,
        )
        return ev.eval(expr)

    def _encode_instruction(self, st: Statement, bits: int, origin: int, offset: int, pass2: bool) -> bytes:
        m = st.mnemonic or ""
        ops = [parse_operand(x, st.line) for x in (st.operands or []) if x]

        if m in {"rep"}:
            if len(ops) == 1 and isinstance(ops[0], OperandImm):
                nested = Statement(
                    kind="instruction",
                    line=st.line,
                    mnemonic=ops[0].expr.strip().lower(),
                    operands=[],
                    bits=bits,
                    global_label=st.global_label,
                )
                return bytes([0xF3]) + self._encode_instruction(nested, bits, origin, offset + 1, pass2)
            if len(ops) == 0:
                return bytes([0xF3])
            raise AsmError('invalid operand combination for "rep"', st.line)

        no_arg = {
            "ret": [0xC3],
            "iret": [0xCF],
            "cli": [0xFA],
            "sti": [0xFB],
            "lodsb": [0xAC],
            "stosb": [0xAA],
            "movsb": [0xA4],
            "cld": [0xFC],
            "std": [0xFD],
            "hlt": [0xF4],
            "nop": [0x90],
            "pusha": [0x60],
            "popa": [0x61],
            "pushf": [0x9C],
            "popf": [0x9D],
        }
        if m in no_arg:
            if ops:
                raise AsmError(f'instruction "{m}" does not take operands', st.line)
            return bytes(no_arg[m])

        if m == "int":
            if len(ops) != 1 or not isinstance(ops[0], OperandImm):
                raise AsmError('invalid operand combination for "int"', st.line)
            val = self._resolve_expr(ops[0].expr, st.line, st.global_label, pass2)
            self._check_range(val, 8, st.line)
            return bytes([0xCD, val & 0xFF])

        if m in {"jmp", "call"}:
            return self._encode_jmp_call(m, ops, st, bits, origin + offset, pass2)

        if m in {
            "je",
            "jne",
            "jg",
            "jl",
            "jge",
            "jle",
            "jz",
            "jnz",
            "ja",
            "jb",
            "jae",
            "jbe",
        }:
            return self._encode_jcc(m, ops, st, bits, origin + offset, pass2)

        if m in {"in", "out"}:
            return self._encode_in_out(m, ops, st, bits, pass2)

        if m in {"lgdt", "lidt"}:
            if len(ops) != 1 or not isinstance(ops[0], OperandMem):
                raise AsmError(f'invalid operand combination for "{m}"', st.line)
            reg = 2 if m == "lgdt" else 3
            enc = self._encode_modrm_with_rm(bits, reg, ops[0], st.line, st.global_label, pass2)
            return bytes([0x0F, 0x01]) + enc

        if m in {"push", "pop"}:
            return self._encode_push_pop(m, ops, st, bits, pass2)

        if m == "xchg":
            return self._encode_xchg(ops, st, bits, pass2)

        if m == "mov":
            return self._encode_mov(ops, st, bits, pass2)

        if m in {"add", "or", "and", "sub", "xor", "cmp"}:
            return self._encode_binop(m, ops, st, bits, pass2)

        if m in {"inc", "dec", "neg", "not", "mul", "div"}:
            return self._encode_unary(m, ops, st, bits, pass2)

        if m in {"shl", "shr"}:
            return self._encode_shift(m, ops, st, bits, pass2)

        raise AsmError(f'unknown instruction "{m}"', st.line)

    def _operand_size(self, op: Operand, bits: int) -> int:
        if isinstance(op, OperandReg):
            return op.reg.size
        if isinstance(op, OperandMem):
            return bits
        if isinstance(op, OperandImm):
            return bits
        return bits

    @staticmethod
    def _int_fits_signed8(v: int) -> bool:
        return -128 <= v <= 127

    def _prefix_for_opsize(self, target_size: int, bits: int) -> bytes:
        if target_size == bits:
            return b""
        if {target_size, bits} == {16, 32}:
            return bytes([0x66])
        return b""

    def _addr_prefix_if_needed(self, rm: OperandMem, bits: int) -> bytes:
        uses_32 = any(
            reg and reg.size == 32 for reg in [rm.base, rm.index]
        )
        uses_16 = any(
            reg and reg.size == 16 for reg in [rm.base, rm.index]
        )
        if uses_16 and bits == 32:
            return bytes([0x67])
        if uses_32 and bits == 16:
            return bytes([0x67])
        return b""

    def _encode_modrm_with_rm(
        self,
        bits: int,
        reg_field: int,
        rm: Operand,
        line: LineInfo,
        global_label: str | None,
        pass2: bool,
    ) -> bytes:
        if isinstance(rm, OperandReg):
            return bytes([(0b11 << 6) | ((reg_field & 7) << 3) | (rm.reg.code & 7)])
        if not isinstance(rm, OperandMem):
            raise AsmError("expected register or memory operand", line)

        out = bytearray()
        disp = 0
        if rm.disp:
            disp = self._resolve_expr(rm.disp, line, global_label, pass2)

        if bits == 16:
            # 16-bit addressing with bx/bp/si/di combinations.
            combo = (rm.base.name if rm.base else None, rm.index.name if rm.index else None)
            rm_code_map = {
                ("bx", "si"): 0,
                ("bx", "di"): 1,
                ("bp", "si"): 2,
                ("bp", "di"): 3,
                ("si", None): 4,
                ("di", None): 5,
                ("bp", None): 6,
                ("bx", None): 7,
                (None, None): 6,
            }
            if combo not in rm_code_map:
                raise AsmError("invalid 16-bit memory addressing mode", line)
            rm_code = rm_code_map[combo]
            if combo == (None, None):
                mod = 0
                modrm = (mod << 6) | ((reg_field & 7) << 3) | rm_code
                out.append(modrm)
                out.extend((disp & 0xFFFF).to_bytes(2, "little", signed=False))
                return bytes(out)
            if disp == 0 and combo != ("bp", None):
                mod = 0
                out.append((mod << 6) | ((reg_field & 7) << 3) | rm_code)
                return bytes(out)
            if self._int_fits_signed8(disp):
                mod = 1
                out.append((mod << 6) | ((reg_field & 7) << 3) | rm_code)
                out.append(disp & 0xFF)
                return bytes(out)
            mod = 2
            out.append((mod << 6) | ((reg_field & 7) << 3) | rm_code)
            out.extend((disp & 0xFFFF).to_bytes(2, "little", signed=False))
            return bytes(out)

        # 32-bit addressing
        base = rm.base.code if rm.base else None
        index = rm.index.code if rm.index else None
        scale_bits = {1: 0, 2: 1, 4: 2, 8: 3}[rm.scale]

        use_sib = rm.index is not None or (rm.base is not None and rm.base.name == "esp") or rm.base is None

        if not use_sib:
            assert base is not None
            if disp == 0 and base != 5:
                mod = 0
                out.append((mod << 6) | ((reg_field & 7) << 3) | base)
                return bytes(out)
            if self._int_fits_signed8(disp):
                mod = 1
                out.append((mod << 6) | ((reg_field & 7) << 3) | base)
                out.append(disp & 0xFF)
                return bytes(out)
            mod = 2
            out.append((mod << 6) | ((reg_field & 7) << 3) | base)
            out.extend((disp & 0xFFFFFFFF).to_bytes(4, "little", signed=False))
            return bytes(out)

        # SIB-based addressing
        if base is None and index is None:
            mod = 0
            out.append((mod << 6) | ((reg_field & 7) << 3) | 4)
            sib = (0 << 6) | (4 << 3) | 5
            out.append(sib)
            out.extend((disp & 0xFFFFFFFF).to_bytes(4, "little", signed=False))
            return bytes(out)

        if base is None:
            mod = 0
            out.append((mod << 6) | ((reg_field & 7) << 3) | 4)
            sib = (scale_bits << 6) | ((index if index is not None else 4) << 3) | 5
            out.append(sib)
            out.extend((disp & 0xFFFFFFFF).to_bytes(4, "little", signed=False))
            return bytes(out)

        if disp == 0 and base != 5:
            mod = 0
            out.append((mod << 6) | ((reg_field & 7) << 3) | 4)
            sib = (scale_bits << 6) | ((index if index is not None else 4) << 3) | base
            out.append(sib)
            return bytes(out)
        if self._int_fits_signed8(disp):
            mod = 1
            out.append((mod << 6) | ((reg_field & 7) << 3) | 4)
            sib = (scale_bits << 6) | ((index if index is not None else 4) << 3) | base
            out.append(sib)
            out.append(disp & 0xFF)
            return bytes(out)

        mod = 2
        out.append((mod << 6) | ((reg_field & 7) << 3) | 4)
        sib = (scale_bits << 6) | ((index if index is not None else 4) << 3) | base
        out.append(sib)
        out.extend((disp & 0xFFFFFFFF).to_bytes(4, "little", signed=False))
        return bytes(out)

    def _rm_has_addr_prefix(self, op: Operand, bits: int) -> bytes:
        if isinstance(op, OperandMem):
            return self._addr_prefix_if_needed(op, bits)
        return b""

    def _encode_mov(self, ops: list[Operand], st: Statement, bits: int, pass2: bool) -> bytes:
        if len(ops) != 2:
            raise AsmError('invalid operand combination for "mov"', st.line)
        dst, src = ops

        # mov reg, imm
        if isinstance(dst, OperandReg) and isinstance(src, OperandImm):
            if dst.reg.kind == "gpr":
                size = dst.reg.size
                val = self._resolve_expr(src.expr, st.line, st.global_label, pass2)
                prefix = self._prefix_for_opsize(size, bits)
                if size == 8:
                    self._check_range(val, 8, st.line)
                    return prefix + bytes([0xB0 + dst.reg.code, val & 0xFF])
                width = 16 if size == 16 else 32
                self._check_range(val, width, st.line)
                return prefix + bytes([0xB8 + dst.reg.code]) + (val & ((1 << width) - 1)).to_bytes(
                    width // 8, "little", signed=False
                )

        # mov sreg, rm16
        if isinstance(dst, OperandReg) and dst.reg.kind == "sreg":
            if isinstance(src, (OperandReg, OperandMem)):
                pref = self._rm_has_addr_prefix(src, bits)
                enc = self._encode_modrm_with_rm(bits, dst.reg.code, src, st.line, st.global_label, pass2)
                return pref + bytes([0x8E]) + enc

        # mov rm16, sreg
        if isinstance(src, OperandReg) and src.reg.kind == "sreg":
            if isinstance(dst, (OperandReg, OperandMem)):
                pref = self._rm_has_addr_prefix(dst, bits)
                enc = self._encode_modrm_with_rm(bits, src.reg.code, dst, st.line, st.global_label, pass2)
                return pref + bytes([0x8C]) + enc

        # mov creg, r32
        if isinstance(dst, OperandReg) and dst.reg.kind == "creg" and isinstance(src, OperandReg) and src.reg.size == 32:
            modrm = (0b11 << 6) | ((dst.reg.code & 7) << 3) | (src.reg.code & 7)
            return bytes([0x0F, 0x22, modrm])

        # mov r32, creg
        if isinstance(src, OperandReg) and src.reg.kind == "creg" and isinstance(dst, OperandReg) and dst.reg.size == 32:
            modrm = (0b11 << 6) | ((src.reg.code & 7) << 3) | (dst.reg.code & 7)
            return bytes([0x0F, 0x20, modrm])

        # mov rm, reg
        if isinstance(src, OperandReg) and isinstance(dst, (OperandReg, OperandMem)) and src.reg.kind == "gpr":
            size = src.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(dst, bits)
            opcode = 0x88 if size == 8 else 0x89
            enc = self._encode_modrm_with_rm(bits if size != 16 or bits == 16 else bits, src.reg.code, dst, st.line, st.global_label, pass2)
            return pref + bytes([opcode]) + enc

        # mov reg, rm
        if isinstance(dst, OperandReg) and isinstance(src, (OperandReg, OperandMem)) and dst.reg.kind == "gpr":
            size = dst.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(src, bits)
            opcode = 0x8A if size == 8 else 0x8B
            enc = self._encode_modrm_with_rm(bits, dst.reg.code, src, st.line, st.global_label, pass2)
            return pref + bytes([opcode]) + enc

        # mov rm, imm
        if isinstance(dst, (OperandReg, OperandMem)) and isinstance(src, OperandImm):
            size = self._operand_size(dst, bits)
            if isinstance(dst, OperandReg):
                size = dst.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(dst, bits)
            val = self._resolve_expr(src.expr, st.line, st.global_label, pass2)
            if size == 8:
                self._check_range(val, 8, st.line)
                enc = self._encode_modrm_with_rm(bits, 0, dst, st.line, st.global_label, pass2)
                return pref + bytes([0xC6]) + enc + bytes([val & 0xFF])
            width = 16 if size == 16 else 32
            self._check_range(val, width, st.line)
            enc = self._encode_modrm_with_rm(bits, 0, dst, st.line, st.global_label, pass2)
            return pref + bytes([0xC7]) + enc + (val & ((1 << width) - 1)).to_bytes(
                width // 8, "little", signed=False
            )

        raise AsmError('invalid operand combination for "mov"', st.line)

    def _encode_push_pop(self, m: str, ops: list[Operand], st: Statement, bits: int, pass2: bool) -> bytes:
        if len(ops) != 1:
            raise AsmError(f'invalid operand combination for "{m}"', st.line)
        op = ops[0]
        if isinstance(op, OperandReg) and op.reg.kind == "gpr" and op.reg.size in {16, 32}:
            pref = self._prefix_for_opsize(op.reg.size, bits)
            base = 0x50 if m == "push" else 0x58
            return pref + bytes([base + op.reg.code])

        if m == "push" and isinstance(op, OperandImm):
            val = self._resolve_expr(op.expr, st.line, st.global_label, pass2)
            width = 16 if bits == 16 else 32
            self._check_range(val, width, st.line)
            return bytes([0x68]) + (val & ((1 << width) - 1)).to_bytes(width // 8, "little", signed=False)

        if isinstance(op, (OperandReg, OperandMem)):
            pref = self._rm_has_addr_prefix(op, bits)
            if m == "push":
                return pref + bytes([0xFF]) + self._encode_modrm_with_rm(bits, 6, op, st.line, st.global_label, pass2)
            return pref + bytes([0x8F]) + self._encode_modrm_with_rm(bits, 0, op, st.line, st.global_label, pass2)

        raise AsmError(f'invalid operand combination for "{m}"', st.line)

    def _encode_xchg(self, ops: list[Operand], st: Statement, bits: int, pass2: bool) -> bytes:
        if len(ops) != 2:
            raise AsmError('invalid operand combination for "xchg"', st.line)
        a, b = ops
        if isinstance(a, OperandReg) and isinstance(b, OperandReg) and a.reg.kind == "gpr" and b.reg.kind == "gpr":
            if a.reg.size == b.reg.size and a.reg.size in {16, 32} and a.reg.code == 0:
                pref = self._prefix_for_opsize(a.reg.size, bits)
                return pref + bytes([0x90 + b.reg.code])

        if isinstance(a, (OperandReg, OperandMem)) and isinstance(b, OperandReg) and b.reg.kind == "gpr":
            size = b.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(a, bits)
            opcode = 0x86 if size == 8 else 0x87
            enc = self._encode_modrm_with_rm(bits, b.reg.code, a, st.line, st.global_label, pass2)
            return pref + bytes([opcode]) + enc

        if isinstance(a, OperandReg) and isinstance(b, (OperandReg, OperandMem)) and a.reg.kind == "gpr":
            size = a.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(b, bits)
            opcode = 0x86 if size == 8 else 0x87
            enc = self._encode_modrm_with_rm(bits, a.reg.code, b, st.line, st.global_label, pass2)
            return pref + bytes([opcode]) + enc

        raise AsmError('invalid operand combination for "xchg"', st.line)

    def _encode_binop(self, m: str, ops: list[Operand], st: Statement, bits: int, pass2: bool) -> bytes:
        if len(ops) != 2:
            raise AsmError(f'invalid operand combination for "{m}"', st.line)
        dst, src = ops
        op_map = {
            "add": (0x00, 0x02, 0),
            "or": (0x08, 0x0A, 1),
            "and": (0x20, 0x22, 4),
            "sub": (0x28, 0x2A, 5),
            "xor": (0x30, 0x32, 6),
            "cmp": (0x38, 0x3A, 7),
        }
        base_rm_reg, base_reg_rm, imm_group = op_map[m]

        if isinstance(dst, (OperandReg, OperandMem)) and isinstance(src, OperandReg) and src.reg.kind == "gpr":
            size = src.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(dst, bits)
            opcode = base_rm_reg if size == 8 else base_rm_reg + 1
            enc = self._encode_modrm_with_rm(bits, src.reg.code, dst, st.line, st.global_label, pass2)
            return pref + bytes([opcode]) + enc

        if isinstance(dst, OperandReg) and isinstance(src, (OperandReg, OperandMem)) and dst.reg.kind == "gpr":
            size = dst.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(src, bits)
            opcode = base_reg_rm if size == 8 else base_reg_rm + 1
            enc = self._encode_modrm_with_rm(bits, dst.reg.code, src, st.line, st.global_label, pass2)
            return pref + bytes([opcode]) + enc

        if isinstance(dst, (OperandReg, OperandMem)) and isinstance(src, OperandImm):
            size = self._operand_size(dst, bits)
            if isinstance(dst, OperandReg):
                size = dst.reg.size
            pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(dst, bits)
            val = self._resolve_expr(src.expr, st.line, st.global_label, pass2)
            if size == 8:
                self._check_range(val, 8, st.line)
                enc = self._encode_modrm_with_rm(bits, imm_group, dst, st.line, st.global_label, pass2)
                return pref + bytes([0x80]) + enc + bytes([val & 0xFF])
            width = 16 if size == 16 else 32
            self._check_range(val, width, st.line)
            enc = self._encode_modrm_with_rm(bits, imm_group, dst, st.line, st.global_label, pass2)
            return pref + bytes([0x81]) + enc + (val & ((1 << width) - 1)).to_bytes(width // 8, "little", signed=False)

        raise AsmError(f'invalid operand combination for "{m}"', st.line)

    def _encode_unary(self, m: str, ops: list[Operand], st: Statement, bits: int, pass2: bool) -> bytes:
        if len(ops) != 1:
            raise AsmError(f'invalid operand combination for "{m}"', st.line)
        op = ops[0]

        if m in {"inc", "dec"} and isinstance(op, OperandReg) and op.reg.kind == "gpr" and op.reg.size in {16, 32}:
            pref = self._prefix_for_opsize(op.reg.size, bits)
            base = 0x40 if m == "inc" else 0x48
            return pref + bytes([base + op.reg.code])

        group = {
            "inc": 0,
            "dec": 1,
            "not": 2,
            "neg": 3,
            "mul": 4,
            "div": 6,
        }[m]
        size = self._operand_size(op, bits)
        if isinstance(op, OperandReg):
            size = op.reg.size
        pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(op, bits)
        opcode = 0xF6 if size == 8 else 0xF7
        if m in {"inc", "dec"} and size == 8:
            opcode = 0xFE
        enc = self._encode_modrm_with_rm(bits, group, op, st.line, st.global_label, pass2)
        return pref + bytes([opcode]) + enc

    def _encode_shift(self, m: str, ops: list[Operand], st: Statement, bits: int, pass2: bool) -> bytes:
        if len(ops) != 2:
            raise AsmError(f'invalid operand combination for "{m}"', st.line)
        dst, cnt = ops
        group = 4 if m == "shl" else 5
        size = self._operand_size(dst, bits)
        if isinstance(dst, OperandReg):
            size = dst.reg.size
        pref = self._prefix_for_opsize(size, bits) + self._rm_has_addr_prefix(dst, bits)

        if isinstance(cnt, OperandImm):
            val = self._resolve_expr(cnt.expr, st.line, st.global_label, pass2)
            self._check_range(val, 8, st.line)
            opcode = 0xC0 if size == 8 else 0xC1
            return (
                pref
                + bytes([opcode])
                + self._encode_modrm_with_rm(bits, group, dst, st.line, st.global_label, pass2)
                + bytes([val & 0xFF])
            )

        if isinstance(cnt, OperandReg) and cnt.reg.name == "cl":
            opcode = 0xD2 if size == 8 else 0xD3
            return pref + bytes([opcode]) + self._encode_modrm_with_rm(bits, group, dst, st.line, st.global_label, pass2)

        raise AsmError(f'invalid operand combination for "{m}"', st.line)

    def _encode_jmp_call(
        self, m: str, ops: list[Operand], st: Statement, bits: int, ip: int, pass2: bool
    ) -> bytes:
        if len(ops) != 1:
            raise AsmError(f'invalid operand combination for "{m}"', st.line)
        op = ops[0]

        if isinstance(op, (OperandReg, OperandMem)):
            reg = 4 if m == "jmp" else 2
            pref = self._rm_has_addr_prefix(op, bits)
            return pref + bytes([0xFF]) + self._encode_modrm_with_rm(bits, reg, op, st.line, st.global_label, pass2)

        if isinstance(op, OperandImm):
            width = 16 if bits == 16 else 32
            opcode = 0xE9 if m == "jmp" else 0xE8
            size = 2 if bits == 16 else 4
            target = self._resolve_expr(op.expr, st.line, st.global_label, pass2)
            rel = target - (ip + 1 + size)
            mask = (1 << width) - 1
            return bytes([opcode]) + (rel & mask).to_bytes(size, "little", signed=False)

        raise AsmError(f'invalid operand combination for "{m}"', st.line)

    def _encode_jcc(
        self, m: str, ops: list[Operand], st: Statement, bits: int, ip: int, pass2: bool
    ) -> bytes:
        if len(ops) != 1 or not isinstance(ops[0], OperandImm):
            raise AsmError(f'invalid operand combination for "{m}"', st.line)
        cc = {
            "ja": 0x87,
            "jae": 0x83,
            "jb": 0x82,
            "jbe": 0x86,
            "je": 0x84,
            "jz": 0x84,
            "jne": 0x85,
            "jnz": 0x85,
            "jg": 0x8F,
            "jge": 0x8D,
            "jl": 0x8C,
            "jle": 0x8E,
        }[m]
        size = 2 if bits == 16 else 4
        target = self._resolve_expr(ops[0].expr, st.line, st.global_label, pass2)
        rel = target - (ip + 2 + size)
        mask = (1 << (16 if bits == 16 else 32)) - 1
        return bytes([0x0F, cc]) + (rel & mask).to_bytes(size, "little", signed=False)

    def _encode_in_out(self, m: str, ops: list[Operand], st: Statement, bits: int, pass2: bool) -> bytes:
        if len(ops) != 2:
            raise AsmError(f'invalid operand combination for "{m}"', st.line)
        a, b = ops

        if m == "in":
            if not isinstance(a, OperandReg) or a.reg.kind != "gpr" or a.reg.size not in {8, 16, 32}:
                raise AsmError('invalid operand combination for "in"', st.line)
            if isinstance(b, OperandImm):
                port = self._resolve_expr(b.expr, st.line, st.global_label, pass2)
                self._check_range(port, 8, st.line)
                return bytes([0xE4 if a.reg.size == 8 else 0xE5, port & 0xFF])
            if isinstance(b, OperandReg) and b.reg.name == "dx":
                return bytes([0xEC if a.reg.size == 8 else 0xED])
            raise AsmError('invalid operand combination for "in"', st.line)

        # out
        if isinstance(a, OperandImm) and isinstance(b, OperandReg) and b.reg.kind == "gpr" and b.reg.size in {8, 16, 32}:
            port = self._resolve_expr(a.expr, st.line, st.global_label, pass2)
            self._check_range(port, 8, st.line)
            return bytes([0xE6 if b.reg.size == 8 else 0xE7, port & 0xFF])
        if isinstance(a, OperandReg) and a.reg.name == "dx" and isinstance(b, OperandReg) and b.reg.kind == "gpr" and b.reg.size in {8, 16, 32}:
            return bytes([0xEE if b.reg.size == 8 else 0xEF])

        raise AsmError('invalid operand combination for "out"', st.line)

    def _warn_unused_labels(self) -> None:
        for label, line in self.symbol_line.items():
            if label.startswith("."):
                continue
            if label not in self.referenced:
                self.warnings.append(AsmWarning(f'label "{label}" defined but never referenced', line))


def to_intel_hex(blob: bytes) -> str:
    out: list[str] = []
    addr = 0
    rec_size = 16
    while addr < len(blob):
        chunk = blob[addr : addr + rec_size]
        count = len(chunk)
        rectype = 0
        payload = [count, (addr >> 8) & 0xFF, addr & 0xFF, rectype, *chunk]
        csum = ((~(sum(payload) & 0xFF) + 1) & 0xFF)
        out.append(":" + "".join(f"{b:02X}" for b in payload) + f"{csum:02X}")
        addr += count
    out.append(":00000001FF")
    return "\n".join(out) + "\n"


def parse_define(item: str) -> tuple[str, int]:
    if "=" not in item:
        raise ValueError("define must be NAME=VALUE")
    name, value = item.split("=", 1)
    name = name.strip()
    value = value.strip().replace("#", "")
    if not name:
        raise ValueError("empty define name")
    return name, int(value, 0)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sasm", description="SovietOS assembler")
    parser.add_argument("input", type=pathlib.Path, help="input .sasm file")
    parser.add_argument("-o", "--output", type=pathlib.Path, default=pathlib.Path("out.bin"))
    parser.add_argument("-f", "--format", choices=["bin", "hex"], default="bin")
    parser.add_argument("-I", "--include", action="append", default=[], help="include search path")
    parser.add_argument("-D", "--define", action="append", default=[], help="define NAME=VALUE")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--map", dest="map_file", type=pathlib.Path)
    parser.add_argument("--dump", action="store_true", help="print source listing with bytes")
    return parser


def emit_listing(listing: Iterable[tuple[int, bytes, LineInfo]]) -> str:
    rows = []
    for addr, code, line in listing:
        hex_bytes = " ".join(f"{b:02X}" for b in code)
        rows.append(f"{addr:08X}  {hex_bytes:<32}  {line.path.name}:{line.line_no:04d}  {line.text}")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    try:
        defines = dict(parse_define(item) for item in args.define)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    include_paths = [pathlib.Path(p).resolve() for p in args.include]
    include_paths.append(args.input.resolve().parent)

    assembler = Assembler(include_paths=include_paths, defines=defines, verbose=args.verbose)

    try:
        blob = assembler.assemble(args.input)
    except AsmError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.format == "bin":
        args.output.write_bytes(blob)
    else:
        args.output.write_text(to_intel_hex(blob), encoding="utf-8")

    if args.map_file:
        lines = [f"{name} = 0x{addr:08X}" for name, addr in sorted(assembler.symbols.items(), key=lambda kv: kv[1])]
        args.map_file.parent.mkdir(parents=True, exist_ok=True)
        args.map_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    if args.dump:
        print(emit_listing(assembler.listing))

    if args.verbose:
        print(f"[INFO] wrote {len(blob)} bytes to {args.output}")

    for warning in assembler.warnings:
        print(str(warning), file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
