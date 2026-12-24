#!/usr/bin/env python3
"""REA-015/U: bounded structural decode of the TsiLang SIB resource.

The "SIB file: TsiLang binary translation data" container wraps a small
flat index followed by N instances of the *public, documented* Borland/
Embarcadero VCL binary property-stream format (Classes.pas TReader/
TWriter, "TPF0" filed-object encoding; reimplemented by many independent,
open-source DFM tools). This module walks that standard, generic
grammar to account for every byte of the resource and to recover the
container's own schema (component class, property names, per-form
binary blob length). It also decodes the record *layout* inside each
TranslationData blob -- section names and per-record property/control
identifiers, which are structural Delphi/TsiLang symbols, not
translated prose -- but it never decodes, stores, or prints the
literal per-language translated text itself, only each value's length
and the whole blob's SHA-256. It also does not infer licensing/kernel
behavior: this is a localization resource, not the driver or
protection logic.

Python 3.8+ stdlib only. Never executes or installs the product.
"""
import argparse
import hashlib
import json
import pathlib
import struct
import sys
import zipfile

try:
    from .rea_structural import PEError, PEView, MAX_PE
except ImportError:
    from rea_structural import PEError, PEView, MAX_PE

ZIP_SHA = "f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671"
ROOT_SHA = "2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b"
ROOT_MEMBER = "Faronics_DFS/DFStd.exe"
RESOURCE_PATH = ("BINARY", "STD_INSTALL_SIB", "4105")
RESOURCE_SHA = "791d980f9f329d37d1abab02e334208991c68c162b086b68bbe975d73e1c74f3"
HEADER = b"SIB file: TsiLang binary translation data\x00"
TPF0 = b"TPF0"
TRAILER = b"\x00\x00"

MAX_RESOURCE_BYTES = 8 * 1024 * 1024
MAX_FORMS = 64
MAX_NAME_LEN = 255
MAX_PROPERTIES = 256
MAX_LIST_ITEMS = 8192
MAX_BINARY_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 16
MAX_TRANSLATION_LINES = 16384
MAX_TRANSLATION_FIELD_CHARS = 8192
CRLF_LE = "\r\n".encode("utf-16-le")

VA_NULL, VA_LIST, VA_INT8, VA_INT16, VA_INT32, VA_EXTENDED = range(6)
VA_STRING, VA_IDENT, VA_FALSE, VA_TRUE, VA_BINARY, VA_SET = range(6, 12)
VA_LSTRING, VA_NIL, VA_COLLECTION, VA_SINGLE, VA_CURRENCY, VA_DATE = range(12, 18)
VA_WSTRING, VA_INT64, VA_UTF8STRING = range(18, 21)
SCALAR_TYPES = {
    VA_INT8: ("<b", 1), VA_INT16: ("<h", 2), VA_INT32: ("<i", 4),
    VA_EXTENDED: (None, 10), VA_SINGLE: (None, 4), VA_CURRENCY: (None, 8),
    VA_DATE: (None, 8), VA_INT64: (None, 8),
}


class TsiLangError(ValueError):
    pass


class _Cursor:
    __slots__ = ("data", "off")

    def __init__(self, data, off):
        self.data = data
        self.off = off

    def byte(self):
        if self.off >= len(self.data):
            raise TsiLangError("Truncated stream at %d" % self.off)
        value = self.data[self.off]
        self.off += 1
        return value

    def take(self, n):
        end = self.off + n
        if n < 0 or end > len(self.data):
            raise TsiLangError("Truncated stream wanting %d bytes at %d" % (n, self.off))
        chunk = self.data[self.off:end]
        self.off = end
        return chunk

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def shortstring(self, max_len=MAX_NAME_LEN):
        n = self.byte()
        if n > max_len:
            raise TsiLangError("Short string exceeds bound at %d" % self.off)
        return self.take(n)


def _read_value(cursor, depth):
    if depth > MAX_DEPTH:
        raise TsiLangError("Value nesting exceeds bound at %d" % cursor.off)
    vatype = cursor.byte()
    if vatype in (VA_NULL, VA_NIL):
        return None
    if vatype == VA_LIST:
        items = []
        while cursor.byte() != VA_NULL:
            cursor.off -= 1
            if len(items) >= MAX_LIST_ITEMS:
                raise TsiLangError("List exceeds bound at %d" % cursor.off)
            items.append(_read_value(cursor, depth + 1))
        return items
    if vatype in (VA_STRING, VA_IDENT):
        return bytes(cursor.shortstring())
    if vatype == VA_FALSE:
        return False
    if vatype == VA_TRUE:
        return True
    if vatype == VA_BINARY:
        n = cursor.u32()
        if n > MAX_BINARY_BYTES:
            raise TsiLangError("Binary value exceeds bound at %d" % cursor.off)
        return bytes(cursor.take(n))
    if vatype == VA_SET:
        items = []
        while cursor.byte() != 0:
            cursor.off -= 1
            if len(items) >= MAX_LIST_ITEMS:
                raise TsiLangError("Set exceeds bound at %d" % cursor.off)
            items.append(bytes(cursor.shortstring()))
        return items
    if vatype in (VA_LSTRING, VA_WSTRING, VA_UTF8STRING):
        n = cursor.u32()
        if vatype == VA_WSTRING:
            n *= 2
        if n > MAX_BINARY_BYTES:
            raise TsiLangError("Long string exceeds bound at %d" % cursor.off)
        return bytes(cursor.take(n))
    if vatype in SCALAR_TYPES:
        fmt, size = SCALAR_TYPES[vatype]
        raw = cursor.take(size)
        return struct.unpack(fmt, raw)[0] if fmt else bytes(raw)
    if vatype == VA_COLLECTION:
        raise TsiLangError("Unsupported vaCollection at %d" % cursor.off)
    raise TsiLangError("Unknown property value type %d at %d" % (vatype, cursor.off - 1))


def _read_component(cursor, depth):
    if depth > MAX_DEPTH:
        raise TsiLangError("Component nesting exceeds bound at %d" % cursor.off)
    cls = bytes(cursor.shortstring())
    name = bytes(cursor.shortstring())
    properties = {}
    while True:
        pname = bytes(cursor.shortstring())
        if not pname:
            break
        if len(properties) >= MAX_PROPERTIES:
            raise TsiLangError("Property count exceeds bound at %d" % cursor.off)
        if pname in properties:
            raise TsiLangError("Duplicate property %r at %d" % (pname, cursor.off))
        properties[pname] = _read_value(cursor, 0)
    children = []
    while cursor.off < len(cursor.data) and cursor.data[cursor.off] != 0:
        if len(children) >= MAX_FORMS:
            raise TsiLangError("Child component count exceeds bound at %d" % cursor.off)
        children.append(_read_component(cursor, depth + 1))
    cursor.byte()
    return {"class": cls, "name": name, "properties": properties, "children": children}


def parse_index(data):
    if not data.startswith(HEADER):
        raise TsiLangError("Missing TsiLang SIB header")
    if len(data) > MAX_RESOURCE_BYTES:
        raise TsiLangError("Resource exceeds bounded inspection size")
    off = len(HEADER)
    if off + 4 > len(data):
        raise TsiLangError("Truncated form count")
    count = struct.unpack_from("<I", data, off)[0]
    off += 4
    if count > MAX_FORMS:
        raise TsiLangError("Form count exceeds bound")
    entries = []
    for _ in range(count):
        if off + 2 > len(data):
            raise TsiLangError("Truncated index entry name length")
        name_len = struct.unpack_from("<H", data, off)[0]
        off += 2
        if name_len > MAX_NAME_LEN or off + name_len > len(data):
            raise TsiLangError("Truncated or oversized index entry name")
        name = bytes(data[off:off + name_len])
        off += name_len
        if off + 4 > len(data):
            raise TsiLangError("Truncated index entry value")
        value = struct.unpack_from("<I", data, off)[0]
        off += 4
        entries.append({"name": name, "index_value": value})
    return entries, off


def parse_translation_data(blob, num_languages, lang_delim):
    """Bounded structural decode of one form's TranslationData blob.

    Empirically, each blob is a sequence of UTF-16LE lines terminated by
    CRLF. A line with no ``lang_delim`` byte is a section header (a fixed,
    generic TsiLang schema name such as ``stCaptions_Unicode``, not
    Faronics- or form-specific). A line that contains the delimiter is a
    record belonging to the most recent header: ``name`` + ``lang_delim``
    + one value per declared language + a trailing ``lang_delim`` (hence
    ``num_languages + 2`` split fields with an empty last field).

    This function returns the section names, record names (Delphi
    property/control identifiers -- structural symbols, not translated
    prose) and, for each record, only the per-language value *lengths* in
    UTF-16LE code units. It never returns, stores, or prints the literal
    per-language text. Raises TsiLangError if the blob does not match
    this layout, rather than guessing a looser one.
    """
    if lang_delim < 0 or lang_delim > 0xFF:
        raise TsiLangError("LangDelim out of byte range: %r" % (lang_delim,))
    delim = bytes([lang_delim, 0])
    if len(blob) % 2:
        raise TsiLangError("TranslationData length is not UTF-16LE aligned")
    if not blob.endswith(CRLF_LE):
        raise TsiLangError("TranslationData does not end with a CRLF record terminator")
    body = blob[:-len(CRLF_LE)]
    lines = body.split(CRLF_LE) if body else []
    if len(lines) > MAX_TRANSLATION_LINES:
        raise TsiLangError("TranslationData line count exceeds bound")
    sections = []
    current = None
    for line in lines:
        fields = line.split(delim)
        if any(len(f) // 2 > MAX_TRANSLATION_FIELD_CHARS for f in fields):
            raise TsiLangError("TranslationData field exceeds bound")
        if len(fields) == 1:
            current = {"name": fields[0].decode("utf-16-le"), "records": []}
            sections.append(current)
            continue
        if current is None:
            raise TsiLangError("TranslationData record precedes any section header")
        if len(fields) != num_languages + 2:
            raise TsiLangError(
                "TranslationData record field count %d != expected %d"
                % (len(fields), num_languages + 2)
            )
        if fields[-1] != b"":
            raise TsiLangError("TranslationData record missing trailing delimiter")
        current["records"].append({
            "name": fields[0].decode("utf-16-le"),
            "value_lengths": [len(f) // 2 for f in fields[1:-1]],
        })
    return {
        "schema": "rea-015-v-tsilang-translation-data-v1",
        "lang_delim": lang_delim,
        "num_languages": num_languages,
        "section_count": len(sections),
        "sections": [
            {"name": s["name"], "record_count": len(s["records"]), "records": s["records"]}
            for s in sections
        ],
        "limitations": (
            "Decodes only the record layout (section names, property/control "
            "identifiers, and per-language value lengths in UTF-16LE code "
            "units); never reads, stores, or prints the literal translated "
            "text itself."
        ),
    }


def parse_stream(data):
    """Fully decode one TsiLang SIB resource; raises TsiLangError unless
    every byte is accounted for, including the trailing terminator.

    The per-entry ``index_value`` integer is captured verbatim but its
    semantic role is explicitly left unestablished: it is observed not
    to equal any TPF0 component's serialized byte length, so no claim
    is made about what it encodes (left as an open, labeled unknown).
    """
    entries, off = parse_index(data)
    forms = []
    for entry in entries:
        if data[off:off + 4] != TPF0:
            raise TsiLangError("Expected TPF0 marker at %d" % off)
        off += 4
        cursor = _Cursor(data, off)
        component = _read_component(cursor, 0)
        off = cursor.off
        translation = component["properties"].get(b"TranslationData")
        form = {
            "index_name": entry["name"].decode("latin1"),
            "index_value": entry["index_value"],
            "component_class": component["class"].decode("latin1"),
            "component_name": component["name"].decode("latin1"),
            "property_names": [k.decode("latin1") for k in component["properties"]],
            "child_components": len(component["children"]),
            "translation_data_bytes": len(translation) if translation is not None else None,
            "translation_data_sha256": (
                hashlib.sha256(translation).hexdigest() if translation is not None else None
            ),
        }
        if translation is not None:
            num_languages = component["properties"].get(b"NumOfLanguages")
            lang_delim = component["properties"].get(b"LangDelim")
            if isinstance(num_languages, int) and isinstance(lang_delim, int):
                try:
                    form["translation_data_structure"] = parse_translation_data(
                        translation, num_languages, lang_delim
                    )
                except TsiLangError as exc:
                    form["translation_data_structure_error"] = str(exc)
            else:
                form["translation_data_structure_error"] = (
                    "NumOfLanguages/LangDelim missing or not an integer property"
                )
        forms.append(form)
    trailer = data[off:off + len(TRAILER)]
    if trailer != TRAILER:
        raise TsiLangError("Unexpected trailing bytes after last component: %r" % trailer)
    off += len(TRAILER)
    if off != len(data):
        raise TsiLangError("Residual %d unparsed byte(s) after trailer" % (len(data) - off))
    return {
        "schema": "rea-015-u-tsilang-stream-v1",
        "resource_bytes": len(data),
        "resource_sha256": hashlib.sha256(data).hexdigest(),
        "form_count": len(forms),
        "forms": forms,
        "consumed_bytes": off,
        "fully_consumed": off == len(data),
        "format_reference": (
            "Public Borland/Embarcadero VCL TReader/TWriter binary filed-object "
            "format (Classes.pas), not a Faronics- or TsiLang-proprietary secret."
        ),
        "limitations": (
            "Decodes the container's own schema and byte accounting only; does "
            "not read, store, or print the localized UI text inside each "
            "TranslationData blob, and does not claim a semantic meaning for "
            "each index_value field."
        ),
    }


def analyze_archive(path, expect_zip_sha=ZIP_SHA, expect_resource_sha=RESOURCE_SHA):
    zpath = pathlib.Path(path)
    digest = hashlib.sha256()
    with zpath.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            digest.update(chunk)
    if expect_zip_sha and digest.hexdigest() != expect_zip_sha:
        raise TsiLangError("Pinned ZIP SHA-256 mismatch")
    with zipfile.ZipFile(zpath) as archive:
        matches = [m for m in archive.infolist() if m.filename == ROOT_MEMBER]
        if len(matches) != 1 or matches[0].flag_bits & 1 or matches[0].file_size > MAX_PE:
            raise TsiLangError("Missing, encrypted or oversized pinned PE member")
        root = bytearray()
        with archive.open(matches[0]) as fd:
            for chunk in iter(lambda: fd.read(1048576), b""):
                root.extend(chunk)
                if len(root) > matches[0].file_size:
                    raise TsiLangError("Root ZIP member exceeds declared size")
    if len(root) != matches[0].file_size or hashlib.sha256(root).hexdigest() != ROOT_SHA:
        raise TsiLangError("Root ZIP member length/SHA-256 mismatch")
    resources = PEView(bytes(root)).resources(depth=1)
    found = [r for r in resources if tuple(r["path"]) == RESOURCE_PATH]
    if len(found) != 1:
        raise TsiLangError("Missing or duplicate pinned TsiLang resource")
    item = found[0]
    offset, size = item["file_offset"], item["size"]
    if size > MAX_RESOURCE_BYTES or offset < 0 or offset + size > len(root):
        raise TsiLangError("Invalid resource bounds")
    payload = bytes(root[offset:offset + size])
    if hashlib.sha256(payload).hexdigest() != item["sha256"]:
        raise TsiLangError("Resource payload/sha256 mismatch")
    if expect_resource_sha and item["sha256"] != expect_resource_sha:
        raise TsiLangError("Pinned TsiLang resource SHA-256 mismatch")
    report = parse_stream(payload)
    report.update({"zip_sha256": digest.hexdigest(), "root_pe_sha256": hashlib.sha256(root).hexdigest(),
                   "resource_path": "/".join(RESOURCE_PATH)})
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--json")
    args = parser.parse_args(argv)
    try:
        report = analyze_archive(args.archive)
        output = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        if args.json:
            pathlib.Path(args.json).write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 0
    except (OSError, ValueError, PEError, zipfile.BadZipFile) as exc:
        print("REA TsiLang stream inspection ERROR: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
