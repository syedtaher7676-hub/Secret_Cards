"""Resilient decoding, format sniffing, iterative JSON serialization, and quarantine checks."""
from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any

_BINARY_MAGICS = (
    b"%PDF-",
    b"\xff\xd8\xff",
    b"\x89PNG\r\n\x1a\n",
    b"GIF87a",
    b"GIF89a",
    b"PK\x03\x04",
    b"\x1f\x8b\x08",
)

SUPPORTED_EXTENSIONS = {".csv", ".tsv", ".json", ".txt", ".xml"}


class QuarantineError(Exception):
    """Raised when an input file cannot be safely parsed and must be quarantined."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class ParsedFile:
    rel_path: str
    sha256: str
    fmt: str  # csv, tsv, json, fhir, xml, text
    delimiter: str = ","
    text: str = ""
    rows: list[list[str]] | None = None
    json_data: Any = None
    xml_root: ET.Element | None = None


def decode_bytes(raw: bytes) -> str:
    """Decode UTF-8/BOM, UTF-16, or clean cp1252; reject corrupt/binary byte streams."""
    if not raw.strip():
        raise QuarantineError("empty_file")
    for magic in _BINARY_MAGICS:
        if raw.startswith(magic):
            raise QuarantineError("unsupported_binary")

    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            text = raw[3:].decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise QuarantineError("corrupt_utf8_bom") from exc
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = raw.decode("utf-16", errors="strict")
        except UnicodeDecodeError as exc:
            raise QuarantineError("corrupt_utf16") from exc
    else:
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            # Reject mid-stream UTF-16 BOM markers or NUL bytes in 8-bit text
            if b"\x00" in raw or b"\xff\xfe" in raw or b"\xfe\xff" in raw:
                raise QuarantineError("corrupt_bytes")
            try:
                text = raw.decode("cp1252", errors="strict")
            except UnicodeDecodeError as exc:
                raise QuarantineError("undecodable_text") from exc

    # Reject text dominated by unexpected control characters
    bad_ctrl = sum(1 for ch in text if ord(ch) < 32 and ch not in "\r\n\t")
    if bad_ctrl > 0:
        raise QuarantineError("control_chars_in_text")
    return text


def json_max_depth(obj: Any) -> int:
    """Iterative depth calculation so deeply nested JSON never overflows stack."""
    max_d = 0
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        cur, d = stack.pop()
        if d > max_d:
            max_d = d
        if isinstance(cur, dict):
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, d + 1))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list)):
                    stack.append((v, d + 1))
    return max_d


def dumps_json_safe(obj: Any, indent: int | None = 2) -> str:
    """Serialize JSON iteratively when deeply nested to avoid recursion limits."""
    if json_max_depth(obj) <= 300:
        return json.dumps(obj, ensure_ascii=False, indent=indent) + "\n"

    # Iterative compact JSON serializer for ultra-deep payloads
    out: list[str] = []
    # Stack frames: (kind, val) where kind is 'val', 'raw', or 'iter'
    stack: list[tuple[str, Any]] = [("val", obj)]
    while stack:
        kind, val = stack.pop()
        if kind == "raw":
            out.append(val)
            continue
        if isinstance(val, dict):
            out.append("{")
            items = list(val.items())
            if items:
                stack.append(("raw", "}"))
                for idx in range(len(items) - 1, -1, -1):
                    k, v = items[idx]
                    if idx < len(items) - 1:
                        stack.append(("raw", ", "))
                    stack.append(("val", v))
                    stack.append(("raw", json.dumps(str(k), ensure_ascii=False) + ": "))
            else:
                out.append("}")
        elif isinstance(val, list):
            out.append("[")
            if val:
                stack.append(("raw", "]"))
                for idx in range(len(val) - 1, -1, -1):
                    if idx < len(val) - 1:
                        stack.append(("raw", ", "))
                    stack.append(("val", val[idx]))
            else:
                out.append("]")
        else:
            out.append(json.dumps(val, ensure_ascii=False))
    return "".join(out) + "\n"


def parse_input_file(rel_path: str, sha256: str, raw: bytes, ext: str, max_json_depth: int = 2500) -> ParsedFile:
    """Decode and parse one input file, raising QuarantineError if unsafe or malformed."""
    if ext not in SUPPORTED_EXTENSIONS:
        raise QuarantineError("unsupported_format")

    text = decode_bytes(raw)

    if ext in (".csv", ".tsv"):
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                json.loads(stripped)
                raise QuarantineError("mislabeled_format")
            except ValueError:
                pass
        delim = "\t" if ext == ".tsv" else ","
        try:
            rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delim))
        except csv.Error as exc:
            raise QuarantineError("malformed_csv") from exc
        if not rows:
            raise QuarantineError("empty_csv")
        return ParsedFile(rel_path=rel_path, sha256=sha256, fmt="tsv" if ext == ".tsv" else "csv", delimiter=delim, text=text, rows=rows)

    if ext == ".json":
        try:
            data = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise QuarantineError("malformed_json") from exc
        if json_max_depth(data) > max_json_depth:
            raise QuarantineError("excessive_json_depth")
        fmt = "fhir" if isinstance(data, dict) and data.get("resourceType") == "Bundle" else "json"
        return ParsedFile(rel_path=rel_path, sha256=sha256, fmt=fmt, text=text, json_data=data)

    if ext == ".xml":
        if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            raise QuarantineError("unsafe_xml_entity")
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise QuarantineError("malformed_xml") from exc
        return ParsedFile(rel_path=rel_path, sha256=sha256, fmt="xml", text=text, xml_root=root)

    return ParsedFile(rel_path=rel_path, sha256=sha256, fmt="text", text=text)
