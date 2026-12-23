"""Synthetic REA-015/U TsiLang SIB stream tests; no commercial payloads.

All property names/values below are invented placeholders chosen to
exercise the public Delphi property-stream grammar; none reproduce
Faronics or TsiLang text.
"""
import struct
import unittest

from tools.rea_tsilang_stream import (
    HEADER, TsiLangError, VA_BINARY, VA_FALSE, VA_INT8, VA_LIST, VA_NULL,
    VA_STRING, VA_TRUE, parse_index, parse_stream,
)


def shortstring(value):
    if isinstance(value, str):
        value = value.encode("latin1")
    return bytes([len(value)]) + value


def prop_string(name, value):
    return shortstring(name) + bytes([VA_STRING]) + shortstring(value)


def prop_int8(name, value):
    return shortstring(name) + bytes([VA_INT8]) + struct.pack("<b", value)


def prop_bool(name, value):
    return shortstring(name) + bytes([VA_TRUE if value else VA_FALSE])


def prop_string_list(name, values):
    body = bytes([VA_LIST])
    for value in values:
        body += bytes([VA_STRING]) + shortstring(value)
    body += bytes([VA_NULL])
    return shortstring(name) + body


def prop_binary(name, payload):
    return shortstring(name) + bytes([VA_BINARY]) + struct.pack("<I", len(payload)) + payload


def build_component(cls, name, prop_chunks, children=b""):
    body = shortstring(cls) + shortstring(name)
    for chunk in prop_chunks:
        body += chunk
    body += b"\x00"  # end of property list
    body += children
    body += b"\x00"  # end of child component list
    return b"TPF0" + body


def build_index(entries):
    out = struct.pack("<I", len(entries))
    for name, value in entries:
        name_bytes = name.encode("latin1")
        out += struct.pack("<H", len(name_bytes)) + name_bytes
        out += struct.pack("<I", value)
    return out


def build_resource(forms):
    """forms: list of (index_name, index_value, component_bytes)."""
    data = HEADER + build_index([(n, v) for n, v, _ in forms])
    for _, _, component in forms:
        data += component
    return data + b"\x00\x00"


def sample_component(translation=b"synthetic\x00u\x00n\x00i\x00c\x00o\x00d\x00e\x00"):
    props = [
        prop_string(b"Version", b"1.0.0"),
        prop_string_list(b"LangNames.Strings", [b"ENGLISH", b"GERMAN"]),
        prop_int8(b"NumOfLanguages", 2),
        prop_bool(b"Enabled", True),
        prop_binary(b"TranslationData", translation),
    ]
    return build_component(b"TsiLangLinked", b"", props)


class TsiLangStreamTests(unittest.TestCase):
    def test_single_form_fully_consumed_with_schema_recovered(self):
        data = build_resource([("TFormDemo", 42, sample_component())])
        report = parse_stream(data)
        self.assertTrue(report["fully_consumed"])
        self.assertEqual(report["form_count"], 1)
        form = report["forms"][0]
        self.assertEqual(form["index_name"], "TFormDemo")
        self.assertEqual(form["index_value"], 42)
        self.assertEqual(form["component_class"], "TsiLangLinked")
        self.assertIn("TranslationData", form["property_names"])
        self.assertEqual(form["translation_data_bytes"], len(
            b"synthetic\x00u\x00n\x00i\x00c\x00o\x00d\x00e\x00"))
        self.assertNotIn("synthetic", str(report))

    def test_multiple_forms_in_declared_order(self):
        data = build_resource([
            ("TFormA", 1, sample_component(b"alpha")),
            ("TFormB", 2, sample_component(b"beta")),
        ])
        report = parse_stream(data)
        self.assertEqual([f["index_name"] for f in report["forms"]], ["TFormA", "TFormB"])
        self.assertTrue(report["fully_consumed"])

    def test_index_value_is_not_claimed_to_be_stream_length(self):
        component = sample_component()
        data = build_resource([("TFormDemo", 7, component)])
        report = parse_stream(data)
        form = report["forms"][0]
        self.assertNotEqual(form["index_value"], len(component))
        self.assertIn("not claim", report["limitations"])

    def test_missing_header_is_rejected(self):
        with self.assertRaises(TsiLangError):
            parse_stream(b"not a tsilang resource")

    def test_wrong_trailer_is_rejected(self):
        data = build_resource([("TFormDemo", 1, sample_component())])
        corrupted = data[:-2] + b"\x01\x01"
        with self.assertRaises(TsiLangError):
            parse_stream(corrupted)

    def test_residual_trailing_bytes_are_rejected(self):
        data = build_resource([("TFormDemo", 1, sample_component())]) + b"\x00\x00"
        with self.assertRaises(TsiLangError):
            parse_stream(data)

    def test_truncated_stream_is_rejected(self):
        data = build_resource([("TFormDemo", 1, sample_component())])
        with self.assertRaises(TsiLangError):
            parse_stream(data[:-10])

    def test_oversized_binary_length_is_rejected(self):
        bogus = (HEADER + build_index([("TFormDemo", 1)]) + b"TPF0"
                 + shortstring(b"TsiLangLinked") + shortstring(b"")
                 + shortstring(b"TranslationData") + bytes([VA_BINARY])
                 + struct.pack("<I", 0x7fffffff))
        with self.assertRaises(TsiLangError):
            parse_stream(bogus)

    def test_unknown_value_type_is_rejected(self):
        bogus = (HEADER + build_index([("TFormDemo", 1)]) + b"TPF0"
                 + shortstring(b"TsiLangLinked") + shortstring(b"")
                 + shortstring(b"Oops") + bytes([0xEE]))
        with self.assertRaises(TsiLangError):
            parse_stream(bogus)

    def test_duplicate_property_name_is_rejected(self):
        props = [prop_string(b"Version", b"1.0.0"), prop_string(b"Version", b"2.0.0")]
        component = build_component(b"TsiLangLinked", b"", props)
        data = build_resource([("TFormDemo", 1, component)])
        with self.assertRaises(TsiLangError):
            parse_stream(data)

    def test_index_parses_independently_of_stream_body(self):
        data = build_resource([("TFormA", 11, sample_component()), ("TFormB", 22, sample_component())])
        entries, off = parse_index(data)
        self.assertEqual([(e["name"], e["index_value"]) for e in entries],
                         [(b"TFormA", 11), (b"TFormB", 22)])
        self.assertEqual(data[off:off + 4], b"TPF0")


if __name__ == "__main__":
    unittest.main()
