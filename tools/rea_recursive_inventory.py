#!/usr/bin/env python3
"""REA-015: recursive, read-only component discovery from ZIP and PE resources.

Maps every ZIP member and every PE resource leaf by SHA-256, scans PE headers
regardless of extension, and recursively visits embedded PE/ZIP payloads.
Never executes, installs, unpacks UPX, writes binaries, or invents driver files.
Python >=3.8, stdlib only. Limits are global and fail closed.
"""
import argparse
import hashlib
import io
import json
import pathlib
import struct
import sys
import zipfile

try:
    from .rea_structural import PEError, PEView, MAX_PE
    from .rea_tsilang_stream import TsiLangError, parse_stream as parse_tsilang_stream
except ImportError:
    from rea_structural import PEError, PEView, MAX_PE
    from rea_tsilang_stream import TsiLangError, parse_stream as parse_tsilang_stream

MAX_DEPTH = 4
MAX_ZIP_ENTRIES = 512
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_RESOURCE_LEAVES = 4096
KNOWN_DRIVER_NAMES = ("DeepFrz.sys", "DeepFrzx64.sys",
                      "FarSpace.sys", "FarSpaceX64.sys")
TSILANG_HEADER = b"SIB file: TsiLang binary translation data\x00"
KNOWN_LANGUAGE_TOKENS = (b"PORTUGUESE", b"JAPANESE", b"CHINESE_SIMPLIFIED")

# REA-015 closure categories: every discovered item and every known driver
# name must resolve to exactly one of these four buckets (see
# docs/coverage/REA015_RECURSIVE_DISCOVERY.md).
CLOSURE_EXTRACTED_CONFIRMED = "extracted_confirmed_file"
CLOSURE_PE_CANDIDATE_UNCONFIRMED = "pe_candidate_unconfirmed"
CLOSURE_NAME_REFERENCE_ONLY = "name_reference_only"
CLOSURE_MISSING_UNRESOLVED = "missing_unresolved"
CLOSURE_CATEGORIES = (
    CLOSURE_EXTRACTED_CONFIRMED, CLOSURE_PE_CANDIDATE_UNCONFIRMED,
    CLOSURE_NAME_REFERENCE_ONLY, CLOSURE_MISSING_UNRESOLVED,
)
_CLOSURE_BUCKET_BY_CLASSIFICATION = {
    "observed_pe": CLOSURE_EXTRACTED_CONFIRMED,
    "zip_container": CLOSURE_EXTRACTED_CONFIRMED,
    "tsilang_translation_data": CLOSURE_EXTRACTED_CONFIRMED,
    "png_image": CLOSURE_EXTRACTED_CONFIRMED,
    "jpeg_image": CLOSURE_EXTRACTED_CONFIRMED,
    "rtf_document": CLOSURE_EXTRACTED_CONFIRMED,
    "delphi_form_data": CLOSURE_EXTRACTED_CONFIRMED,
    "url_shortcut": CLOSURE_EXTRACTED_CONFIRMED,
    "text": CLOSURE_EXTRACTED_CONFIRMED,
    "pe_candidate": CLOSURE_PE_CANDIDATE_UNCONFIRMED,
    "invalid_pe_candidate": CLOSURE_PE_CANDIDATE_UNCONFIRMED,
    "unclassified_data": CLOSURE_MISSING_UNRESOLVED,
    "sib_container_unknown": CLOSURE_MISSING_UNRESOLVED,
}


class InventoryError(ValueError):
    pass


def closure_bucket_for(classification):
    """Map a per-artifact classification onto one of the four REA-015
    closure categories: extracted/confirmed file, PE candidate not yet
    confirmed, bare name/string reference, or missing/unresolved
    component. An unrecognized classification fails closed into
    'missing_unresolved' instead of silently counting as resolved.
    """
    return _CLOSURE_BUCKET_BY_CLASSIFICATION.get(classification, CLOSURE_MISSING_UNRESOLVED)


def evaluate_closure(artifacts, driver_components, unresolved):
    """REA-015 closure gate. Reports 'closed' only when every discovered
    artifact is an extracted/confirmed file, every known driver name
    resolves to a confirmed .sys PE, and no unresolved item remains.
    Otherwise the inventory stays explicitly open, naming exactly what
    remains unclassified.
    """
    open_items = []
    for record in artifacts:
        if record["closure_bucket"] != CLOSURE_EXTRACTED_CONFIRMED:
            open_items.append(
                "artifact:" + record["path"] + ":" + record["closure_bucket"])
    for driver in driver_components:
        if driver["closure_bucket"] != CLOSURE_EXTRACTED_CONFIRMED:
            open_items.append(
                "driver:" + driver["name"] + ":" + driver["closure_bucket"])
    for item in unresolved:
        open_items.append("unresolved:" + item["path"] + ":" + item["reason"])
    open_items = sorted(set(open_items))
    return {"closed": not open_items, "open_items": open_items}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def classify(data, name):
    if data.startswith(b"MZ"):
        return "pe_candidate"
    if data.startswith(b"PK\x03\x04"):
        return "zip_container"
    if data.startswith(TSILANG_HEADER):
        return "tsilang_translation_data"
    if data.startswith(b"SIB file"):
        return "sib_container_unknown"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png_image"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg_image"
    if data.startswith(b"{\\rtf"):
        return "rtf_document"
    if data.startswith(b"TPF0"):
        return "delphi_form_data"
    if name.lower().endswith(".url"):
        return "url_shortcut"
    if name.lower().endswith(".txt"):
        return "text"
    return "unclassified_data"


def safe_path(name):
    normalized = name.replace("\\", "/")
    return (bool(normalized) and not normalized.startswith("/")
            and ":" not in normalized and
            all(p not in ("", ".", "..") for p in normalized.split("/")))


def probe_executable(view):
    pe = view.u32(0x3c)
    section_table = pe + 24 + view.u16(pe + 20)
    executable = []
    packed_markers = []
    for i, sec in enumerate(view.sections):
        characteristics = view.u32(section_table + i * 40 + 36)
        if characteristics & 0x20000000:
            executable.append({
                "name": sec["name"], "rva": "0x%x" % sec["rva"],
                "raw_bytes": sec["raw_size"],
                "virtual_bytes": sec["virtual_size"],
            })
        if sec["name"].upper().startswith("UPX"):
            packed_markers.append(sec["name"])
    return executable, packed_markers


def scan_payload(data, label, origin, depth, state, declared_path=None):
    if depth > MAX_DEPTH:
        raise InventoryError("Nested payload depth cap reached")
    if len(data) > MAX_PE:
        raise InventoryError("PE/container payload exceeds byte limit")
    checksum = sha(data)
    kind = classify(data, label)
    record = {
        "path": label, "parent": origin, "size_bytes": len(data),
        "sha256": checksum, "classification": kind,
    }
    if declared_path is not None:
        record["resource_path"] = declared_path
    state["artifacts"].append(record)
    state["total_nodes"] += 1
    if state["total_nodes"] > MAX_RESOURCE_LEAVES:
        raise InventoryError("Total analyzed node cap exceeded")
    if kind == "zip_container":
        scan_zip(io.BytesIO(data), label, depth + 1, state)
        return
    if kind != "pe_candidate":
        if kind == "tsilang_translation_data":
            evidence = {
                "signature": TSILANG_HEADER[:-1].decode("ascii"),
                "header_terminated": True,
                "recognized_language_labels": [
                    token.decode("ascii") for token in KNOWN_LANGUAGE_TOKENS
                    if token in data[:8192]
                ],
                "records_parsed": False,
                "executable_claim": False,
            }
            try:
                stream_report = parse_tsilang_stream(data)
            except TsiLangError:
                stream_report = None
            if stream_report is not None and stream_report["fully_consumed"]:
                # Every byte accounted for via the public VCL TReader/TWriter
                # filed-object grammar (REA-015/U); still excludes the
                # localized UI text inside each TranslationData blob.
                evidence["records_parsed"] = True
                evidence["form_count"] = stream_report["form_count"]
                evidence["forms"] = stream_report["forms"]
            record["format_evidence"] = evidence
        if kind in ("unclassified_data", "sib_container_unknown"):
            state["unresolved"].append({
                "path": label, "reason": "unknown_container_or_data_format",
            })
        return
    try:
        view = PEView(data)
    except PEError as exc:
        record["classification"] = "invalid_pe_candidate"
        record["parse_error"] = str(exc)
        state["unresolved"].append({"path": label, "reason": "pe_parse_failed"})
        return
    sections, markers = probe_executable(view)
    record["classification"] = "observed_pe"
    record["machine"] = "0x%04x" % view.machine
    record["format"] = "PE32+" if view.pe64 else "PE32"
    record["entry_rva"] = "0x%x" % view.entry_rva
    record["executable_sections"] = sections
    record["packer_markers"] = markers
    if markers:
        # UPX0 with virtual bytes and no raw bytes is a packaging indicator;
        # the original code is NOT present/decoded in that on-disk section.
        record["packed_layout"] = {
            "zero_raw_executable_sections": [
                section["name"] for section in sections
                if section["raw_bytes"] == 0 and section["virtual_bytes"] > 0
            ],
            "upx1_raw_bytes": sum(
                sec["raw_size"] for sec in view.sections if sec["name"] == "UPX1"
            ),
            "unpacked_code_recovered": False,
        }
    record["resource_count"] = 0
    state["pe_count"] += 1
    if markers:
        state["unresolved"].append({
            "path": label,
            "reason": "packed_pe_uncompressed_code_unavailable",
            "markers": markers,
        })
    # Track *references* to drivers separately from actual, fully parsed .sys binaries.
    found = [item for item in KNOWN_DRIVER_NAMES
             if item.encode("ascii") in data or item.encode("utf-16le") in data]
    record["driver_filename_references"] = found
    if label.lower().endswith(".sys"):
        state["confirmed_driver_pe_paths"].append(label)
    try:
        resources = view.resources(depth=1)
    except PEError as exc:
        record["resource_parse_error"] = str(exc)
        state["unresolved"].append({"path": label, "reason": "resource_tree_parse_failed"})
        return
    record["resource_count"] = len(resources)
    for leaf in resources:
        if state["total_nodes"] >= MAX_RESOURCE_LEAVES:
            raise InventoryError("Resource cap exceeded")
        location = "::" + "/".join(leaf["path"])
        start, size = leaf["file_offset"], leaf["size"]
        if size < 0 or start < 0 or start + size > len(data):
            raise InventoryError("Resource leaves parent bounds")
        body = data[start:start + size]
        if sha(body) != leaf["sha256"]:
            raise InventoryError("Resource hash mismatch")
        scan_payload(body, label + location, label, depth + 1, state,
                     declared_path=leaf["path"])


def scan_zip(source, label, depth, state):
    if depth > MAX_DEPTH:
        raise InventoryError("ZIP nesting depth exceeded")
    with zipfile.ZipFile(source) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ZIP_ENTRIES:
            raise InventoryError("ZIP contains too many entries")
        for info in entries:
            if info.is_dir():
                continue
            path = info.filename.replace("\\", "/")
            if not safe_path(path) or info.flag_bits & 1:
                state["warnings"].append({
                    "source": label, "path": info.filename,
                    "reason": "unsafe_or_encrypted_entry",
                })
                continue
            if info.file_size > MAX_PE:
                raise InventoryError("ZIP entry exceeds maximum size")
            state["total_decompressed"] += info.file_size
            if state["total_decompressed"] > MAX_TOTAL_BYTES:
                raise InventoryError("Combined ZIP decompressed byte cap exceeded")
            payload = bytearray()
            with archive.open(info) as member:
                while True:
                    chunk = member.read(1024 * 1024)
                    if not chunk:
                        break
                    payload.extend(chunk)
                    if len(payload) > info.file_size:
                        raise InventoryError("ZIP declared length exceeded")
            if len(payload) != info.file_size:
                raise InventoryError("ZIP entry truncated")
            scan_payload(bytes(payload), label + "::" + path, label, depth + 1, state)


def analyze_archive(path, expected_sha256=None):
    archive = pathlib.Path(path)
    source_hash = hashlib.sha256()
    with archive.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            source_hash.update(chunk)
    if expected_sha256 and source_hash.hexdigest() != expected_sha256:
        raise InventoryError("Archive SHA-256 does not match pinned sample")
    state = {
        "artifacts": [], "warnings": [], "unresolved": [],
        "pe_count": 0, "total_nodes": 0, "total_decompressed": 0,
        "confirmed_driver_pe_paths": [],
    }
    scan_zip(archive, archive.name, 0, state)
    counts = {}
    bucket_counts = {}
    for record in state["artifacts"]:
        counts[record["classification"]] = counts.get(record["classification"], 0) + 1
        record["closure_bucket"] = closure_bucket_for(record["classification"])
        bucket_counts[record["closure_bucket"]] = bucket_counts.get(record["closure_bucket"], 0) + 1
    driver_components = []
    for name in KNOWN_DRIVER_NAMES:
        confirmed = any(path.lower().endswith(name.lower())
                        for path in state["confirmed_driver_pe_paths"])
        referenced = any(name in record.get("driver_filename_references", ())
                         for record in state["artifacts"])
        if confirmed:
            bucket = CLOSURE_EXTRACTED_CONFIRMED
        elif referenced:
            bucket = CLOSURE_NAME_REFERENCE_ONLY
        else:
            bucket = CLOSURE_MISSING_UNRESOLVED
        driver_components.append({"name": name, "closure_bucket": bucket})
    closure = evaluate_closure(state["artifacts"], driver_components, state["unresolved"])
    return {
        "schema": "rea-recursive-inventory-v1", "archive_name": archive.name,
        "archive_sha256": source_hash.hexdigest(),
        "artifacts_discovered": len(state["artifacts"]),
        "pe_count": state["pe_count"],
        "top_level_archive_files": sum(1 for r in state["artifacts"]
                                       if r["parent"] == archive.name),
        "class_counts": dict(sorted(counts.items())),
        "closure_bucket_counts": dict(sorted(bucket_counts.items())),
        "driver_components": driver_components,
        "confirmed_driver_pe_paths": state["confirmed_driver_pe_paths"],
        "artifacts": state["artifacts"],
        "warnings": state["warnings"],
        "unresolved": state["unresolved"],
        "closure": closure,
        "scope_closed": closure["closed"],
        "scope_reason": (
            "No unclassified artifact, unconfirmed PE candidate, or unresolved "
            "driver reference remains in this scan."
            if closure["closed"] else
            "Open because: " + "; ".join(closure["open_items"])
        ),
    }


def to_markdown(report):
    lines = ["# REA-015 — inventário recursivo", "",
             "**SHA-256:** " + report["archive_sha256"], "",
             "- Entradas de arquivo ZIP: %d" % report["top_level_archive_files"],
             "- Artefatos/recursos visitados: %d" % report["artifacts_discovered"],
             "- PEs com cabeçalho válido: %d" % report["pe_count"],
             "- Drivers PE confirmados: %d" % len(report["confirmed_driver_pe_paths"]),
             "- Inventário integral fechado: **%s**" %
             ("sim" if report["scope_closed"] else "não"), "",
             "## Artefatos PE", ""]
    for item in report["artifacts"]:
        if item["classification"] == "observed_pe":
            lines += ["- " + item["path"] + " | " + item["sha256"] +
                      " | " + item["machine"] + " | recursos=" + str(item["resource_count"]) +
                      " | marcadores=" + ",".join(item["packer_markers"])]
    lines += ["", "## Classificação de fechamento (REA-015)", "",
              "| Categoria | Quantidade |", "|---|---:|"]
    for category in CLOSURE_CATEGORIES:
        lines.append("| %s | %d |" %
                      (category, report["closure_bucket_counts"].get(category, 0)))
    lines += ["", "## Drivers conhecidos", ""]
    for driver in report["driver_components"]:
        lines.append("- " + driver["name"] + ": " + driver["closure_bucket"])
    lines += ["", "## Pendências", ""]
    for item in report["unresolved"]:
        lines.append("- " + item["path"] + ": " + item["reason"])
    lines += ["", "## Veredito de fechamento", ""]
    if report["closure"]["closed"]:
        lines.append("Inventário **fechado**: todo item resolvido é arquivo "
                      "extraído/confirmado.")
    else:
        lines.append("Inventário **aberto**. " + report["scope_reason"])
    lines += ["", "Este relatório não contém payloads nem comprova extração UPX, "
              "driver em disco ou execução de qualquer código.", ""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--expect-sha256")
    parser.add_argument("--json")
    parser.add_argument("--markdown")
    args = parser.parse_args(argv)
    try:
        result = analyze_archive(args.archive, args.expect_sha256)
        if args.json:
            pathlib.Path(args.json).write_text(
                json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        if args.markdown:
            pathlib.Path(args.markdown).write_text(to_markdown(result), encoding="utf-8")
        return 0
    except (OSError, ValueError, PEError, zipfile.BadZipFile) as exc:
        print("REA recursive inventory error: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
