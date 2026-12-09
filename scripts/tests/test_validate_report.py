#!/usr/bin/env python3
"""Tests for scripts/validate_report.py.

Run: python3 scripts/tests/test_validate_report.py   (needs jsonschema and referencing)

The validator must accept AegisQ's own output (the committed v0.4.0 compat
report is the fixture), reject a report whose fields were renamed or whose
schema_version is not "1", read only the schemas in schemas/, work with the
network disabled, and fail cleanly (exit 2) on input it cannot read.
"""

import contextlib
import copy
import importlib.util
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "scripts", "validate_report.py")
SCHEMAS = os.path.join(REPO, "schemas")
COMPAT_REPORT = os.path.join(REPO, "tests", "compat", "v0.4.0", "simulated-bank.json")
COMPAT_CBOM = os.path.join(REPO, "tests", "compat", "v0.4.0", "simulated-bank.cdx.json")

# Import the script as a module without leaving __pycache__ in scripts/.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("validate_report", SCRIPT)
validate_report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validate_report)


def compat_report():
    with open(COMPAT_REPORT, encoding="utf-8") as fh:
        return json.load(fh)


def minimal_diff(**extra):
    side = {
        "subject": "bank",
        "generated": "2026-01-01T00:00:00Z",
        "summary": {
            "total": 0,
            "by_priority": {},
            "by_status": {},
            "by_asset": {},
            "action_required": 0,
            "pq_safe": 0,
            "suppressed": 0,
        },
    }
    doc = {
        "tool": "aegisq",
        "schema_version": "1",
        "version": "0.5.0",
        "before": side,
        "after": copy.deepcopy(side),
        "counts": {"new": 1},
        "entries": [
            {
                "change": "new",
                "fingerprint": "0123456789abcdef",
                "asset": "MD5",
                "location": "a.py:1",
                "status": "classically-broken",
                "priority_before": None,
                "priority_after": "high",
            }
        ],
        "warnings": [],
    }
    doc.update(extra)
    return doc


def minimal_sizes(**extra):
    doc = {
        "format": "aegisq-bench-sizes/1",
        "schema_version": "1",
        "note": "capacity-planning data, not a security property",
        "parameter_sets": [
            {
                "name": "ML-KEM-768",
                "scheme": "ML-KEM",
                "standard": "FIPS 203",
                "public_key": 1184,
                "secret_key": 2400,
                "ciphertext": 1088,
                "shared_secret": 32,
                "signature": None,
            }
        ],
        "provider_checks": [
            {
                "provider": "aws-lc-rs",
                "parameter_set": "ML-KEM-768",
                "quantity": "public_key",
                "published": 1184,
                "measured": 1184,
                "verdict": "pass",
            }
        ],
        "handshake": {"setup": "in-memory", "results": [{"group": "X25519", "verdict": "skip", "detail": "why"}]},
        "totals": {"pass": 1, "fail": 0, "skip": 1},
    }
    doc.update(extra)
    return doc


def minimal_policy_check(**extra):
    finding = {
        "fingerprint": "0123456789abcdef",
        "path": "services/archive/archive.py",
        "line": 16,
        "asset": "RSA",
        "asset_type": "algorithm",
        "algorithm": "RSA",
        "family": "rsa",
        "usage": "key-establishment",
        "status": "quantum-vulnerable",
        "priority": "high",
        "scope": "Archive protection",
    }
    doc = {
        "tool": "aegisq",
        "schema_version": "1",
        "format": "aegisq-policy-check",
        "version": "0.5.0",
        "policy": {
            "path": "rules.toml",
            "sha256": "0" * 64,
            "name": None,
            "description": None,
            "schema_version": 1,
            "rules": [
                {
                    "id": "archive-rsa-key-transport",
                    "action": "deny",
                    "severity": "high",
                    "description": "No RSA key transport in scope Archive after 2027-06-30",
                    "scope": "Archive*",
                    "paths": [],
                    "after": "2027-06-30",
                    "until": None,
                    "source": None,
                }
            ],
        },
        "report": {"subject": "bank", "generated": "2026-01-01T00:00:00Z", "version": "0.5.0"},
        "as_of": "2027-07-01",
        "fail_on": None,
        "passed": False,
        "summary": {
            "violations": 1,
            "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
            "pending": 0,
            "waived": 0,
            "suppressed": 0,
        },
        "entries": [
            {
                "state": "violation",
                "rule_id": "archive-rsa-key-transport",
                "severity": "high",
                "description": "No RSA key transport in scope Archive after 2027-06-30",
                "source": None,
                "deadline": "2027-06-30",
                "waived_by": None,
                "suppression_reason": None,
                "finding": finding,
            }
        ],
    }
    doc.update(extra)
    return doc


def ai_asset(**extra):
    asset = {
        "kind": "ai-sdk",
        "provider": "openai",
        "name": "openai",
        "ecosystem": "pypi",
        "version": "1.40.0",
        "purl": "pkg:pypi/openai@1.40.0",
        "location": {"path": "requirements.txt", "line": 2},
        "detector": "ai.manifest.dependency",
        "confidence": "high",
        "evidence": "AI SDK package declared in a dependency manifest",
        "notes": [],
        "fingerprint": "0123456789abcdef",
    }
    asset.update(extra)
    return asset


def ai_summary():
    return {
        "review_status": "UNREVIEWED",
        "total": 1,
        "suppressed": 0,
        "by_kind": {"ai-sdk": 1},
        "by_provider": {"openai": 1},
        "by_confidence": {"high": 1},
    }


def no_network(*_args, **_kwargs):
    raise AssertionError("validate_report.py attempted network access")


@contextlib.contextmanager
def network_disabled():
    with mock.patch.object(socket.socket, "connect", no_network), mock.patch.object(
        socket, "create_connection", no_network
    ), mock.patch.object(socket, "getaddrinfo", no_network):
        yield


class ValidateReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aegisq-report-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, doc, name="doc.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return path

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with network_disabled(), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = validate_report.main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def copy_schemas(self):
        target = os.path.join(self.tmp, "schemas")
        os.makedirs(os.path.join(target, os.path.dirname(validate_report.AI_SCHEMA)))
        for name in list(validate_report.KINDS.values()) + [validate_report.AI_SCHEMA, validate_report.DIFF_AI_SCHEMA]:
            shutil.copy(os.path.join(SCHEMAS, name), os.path.join(target, name))
        return target

    def test_default_schema_dir_is_the_repository_copy(self):
        self.assertEqual(os.path.realpath(validate_report.DEFAULT_SCHEMA_DIR), os.path.realpath(SCHEMAS))

    def test_published_schemas_are_valid_and_self_contained(self):
        import jsonschema

        for kind in validate_report.KINDS:
            with network_disabled():
                schema = validate_report.load_schema(SCHEMAS, kind, jsonschema)
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_published_ai_schema_is_valid_and_self_contained(self):
        import jsonschema

        with network_disabled():
            schema = validate_report.load_schema_file(SCHEMAS, validate_report.AI_SCHEMA, jsonschema)
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIn("UNREVIEWED", schema["title"])

    def test_ai_fields_are_validated_against_the_ai_schema(self):
        doc = compat_report()
        doc["ai_assets"] = [ai_asset()]
        doc["ai_summary"] = ai_summary()
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 0, output)
        self.assertIn(validate_report.AI_SCHEMA, output)
        self.assertIn("1 AI assets", output)
        # A malformed asset fails against the AI schema, though the report
        # schema alone would accept it as an unknown field.
        doc["ai_assets"][0]["kind"] = "crystal-ball"
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 1, output)
        self.assertIn("ai_assets/0/kind", output)
        # The two fields come together.
        del doc["ai_summary"]
        doc["ai_assets"][0]["kind"] = "ai-sdk"
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 1, output)
        self.assertIn("ai_summary", output)

    def test_every_route_validates_and_the_provider_route_is_additive(self):
        # Reports written before W1-08c (default-provider, gateway,
        # other-host, unresolved) still validate; `provider` is the one
        # value added; anything else fails.
        for route in ["default-provider", "gateway", "other-host", "unresolved", "provider"]:
            doc = compat_report()
            doc["ai_assets"] = [ai_asset(detector="ai.callsite", route=route)]
            doc["ai_summary"] = ai_summary()
            code, output = self.run_main(self.write(doc))
            self.assertEqual(code, 0, route + ": " + output)
        doc["ai_assets"][0]["route"] = "provider-direct"
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 1, output)
        self.assertIn("ai_assets/0/route", output)

    def test_report_without_ai_fields_does_not_need_the_ai_schema(self):
        schemas = self.copy_schemas()
        os.remove(os.path.join(schemas, validate_report.AI_SCHEMA))
        code, output = self.run_main(COMPAT_REPORT, "--schema-dir", schemas)
        self.assertEqual(code, 0, output)
        doc = compat_report()
        doc["ai_assets"] = []
        doc["ai_summary"] = ai_summary()
        code, output = self.run_main(self.write(doc), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)

    def test_v040_compat_report_validates_offline(self):
        code, output = self.run_main(COMPAT_REPORT)
        self.assertEqual(code, 0, output)
        self.assertIn("valid AegisQ report", output)

    def test_renamed_field_fails(self):
        doc = compat_report()
        doc["finding"] = doc.pop("findings")
        code, output = self.run_main(self.write(doc), "--kind", "report")
        self.assertEqual(code, 1, output)
        self.assertIn("findings", output)

    def test_renamed_nested_field_fails(self):
        doc = compat_report()
        assessment = doc["findings"][0]["assessment"]
        assessment["prio"] = assessment.pop("priority")
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 1, output)
        self.assertIn("priority", output)

    def test_unknown_enum_value_fails(self):
        doc = compat_report()
        doc["findings"][0]["usage"] = "telepathy"
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 1, output)

    def test_other_schema_version_fails(self):
        doc = compat_report()
        doc["schema_version"] = "2"
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 1, output)
        self.assertIn("schema_version", output)

    def test_added_field_is_accepted(self):
        # Adding a field is a minor change: a 1.x consumer keeps validating.
        doc = compat_report()
        doc["a_future_field"] = {"anything": True}
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 0, output)

    def test_diff_is_recognised_and_validated(self):
        code, output = self.run_main(self.write(minimal_diff()))
        self.assertEqual(code, 0, output)
        self.assertIn("valid AegisQ diff", output)
        bad = minimal_diff()
        bad["entries"][0]["change"] = "teleported"
        code, output = self.run_main(self.write(bad))
        self.assertEqual(code, 1, output)

    def test_diff_ai_field_is_validated_against_the_diff_ai_schema(self):
        doc = minimal_diff()
        doc["ai"] = {
            "counts": {"new": 0, "changed": 1, "unsuppressed": 0, "suppressed": 0, "resolved": 0, "unchanged": 0},
            "entries": [
                {
                    "change": "changed",
                    "fingerprint": "0123456789abcdef",
                    "kind": "ai-sdk",
                    "asset": "AI SDK OpenAI",
                    "location": "app/client.py:12",
                    "changed": ["route"],
                    "route_before": "gateway",
                    "route_after": "default-provider",
                }
            ],
        }
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 0, output)
        self.assertIn(validate_report.DIFF_AI_SCHEMA, output)
        # The diff schema alone accepts any `ai`; the AI schema does not.
        doc["ai"]["entries"][0]["route_after"] = "somewhere"
        code, output = self.run_main(self.write(doc))
        self.assertEqual(code, 1, output)
        self.assertIn("ai/entries/0/route_after", output)
        # A diff without `ai` does not need the AI schema.
        schemas = self.copy_schemas()
        os.remove(os.path.join(schemas, validate_report.DIFF_AI_SCHEMA))
        code, output = self.run_main(self.write(minimal_diff()), "--schema-dir", schemas)
        self.assertEqual(code, 0, output)

    def test_bench_sizes_is_recognised_and_validated(self):
        code, output = self.run_main(self.write(minimal_sizes()))
        self.assertEqual(code, 0, output)
        self.assertIn("aegisq-bench-sizes/1", output)
        bad = minimal_sizes()
        bad["provider_checks"][0]["verdict"] = "maybe"
        code, output = self.run_main(self.write(bad))
        self.assertEqual(code, 1, output)

    def test_policy_check_is_recognised_and_validated(self):
        code, output = self.run_main(self.write(minimal_policy_check()))
        self.assertEqual(code, 0, output)
        self.assertIn("valid AegisQ policy check", output)
        bad = minimal_policy_check()
        bad["entries"][0]["state"] = "forgiven"
        code, output = self.run_main(self.write(bad))
        self.assertEqual(code, 1, output)
        code, output = self.run_main(self.write(minimal_policy_check(schema_version="2")))
        self.assertEqual(code, 1, output)

    def feed_record(self, **changes):
        record = {
            "schema_version": "1",
            "record": "ai",
            "subject": "service-a",
            "generated": "2026-01-01T00:00:00Z",
            "fingerprint": "0123456789abcdef",
            "kind": "ai-sdk",
            "name": "openai",
            "provider": "openai",
            "path": "src/app.py",
            "line": 3,
            "confidence": "high",
            "suppressed": False,
        }
        record.update(changes)
        return record

    def write_lines(self, records, name="feed.jsonl"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            for record in records:
                fh.write(json.dumps(record) + "\n")
        return path

    def test_inventory_feed_is_recognised_and_every_line_validated(self):
        crypto = self.feed_record(record="crypto", kind="algorithm", name="RSA-2048", algorithm="RSA-2048", status="quantum-vulnerable", usage="authentication", fingerprint="fedcba9876543210")
        del crypto["provider"]
        code, output = self.run_main(self.write_lines([crypto, self.feed_record()]))
        self.assertEqual(code, 0, output)
        self.assertIn("valid AegisQ inventory feed (2 records, 1 AI)", output)
        # A single record is still a feed.
        code, output = self.run_main(self.write_lines([self.feed_record()]))
        self.assertEqual(code, 0, output)
        # Each line is checked: a bad second record fails, and is named.
        code, output = self.run_main(self.write_lines([self.feed_record(), self.feed_record(fingerprint="not-hex")]))
        self.assertEqual(code, 1, output)
        self.assertIn("record 2: fingerprint", output)
        code, output = self.run_main(self.write_lines([self.feed_record(suppressed="yes")]))
        self.assertEqual(code, 1, output)
        self.assertIn("record 1:", output)
        code, output = self.run_main(self.write_lines([self.feed_record(schema_version="2")]))
        self.assertEqual(code, 1, output)

    def test_inventory_kind_needs_json_lines(self):
        path = os.path.join(self.tmp, "broken.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(self.feed_record()) + "\n{not json\n")
        code, output = self.run_main(path)
        self.assertEqual(code, 2, output)
        code, output = self.run_main(path, "--kind", "inventory")
        self.assertEqual(code, 2, output)
        self.assertIn("line 2", output)
        # An empty feed (a scan with nothing found) is valid when named.
        empty = os.path.join(self.tmp, "empty.jsonl")
        open(empty, "w").close()
        code, output = self.run_main(empty, "--kind", "inventory")
        self.assertEqual(code, 0, output)

    def test_several_files_fail_if_any_fails(self):
        good = self.write(minimal_diff(), "good.json")
        bad = self.write(minimal_diff(schema_version="9"), "bad.json")
        code, output = self.run_main(good, bad)
        self.assertEqual(code, 1, output)
        self.assertIn("OK:", output)
        self.assertIn("INVALID", output)

    def test_cbom_is_not_native_json(self):
        code, output = self.run_main(COMPAT_CBOM)
        self.assertEqual(code, 1, output)
        self.assertIn("validate_cbom.py", output)

    def test_non_object_fails_cleanly(self):
        code, output = self.run_main(self.write([1, 2, 3]))
        self.assertEqual(code, 1, output)
        self.assertIn("INVALID", output)

    def test_malformed_json_fails_cleanly(self):
        path = os.path.join(self.tmp, "broken.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('{"tool": "aegisq", ')
        code, output = self.run_main(path)
        self.assertEqual(code, 2, output)
        self.assertIn("error:", output)

    def test_missing_input_fails_cleanly(self):
        code, output = self.run_main(os.path.join(self.tmp, "absent.json"))
        self.assertEqual(code, 2, output)

    def test_oversized_input_is_refused(self):
        path = self.write(minimal_diff())
        with mock.patch.object(validate_report, "MAX_REPORT_BYTES", 16):
            code, output = self.run_main(path)
        self.assertEqual(code, 2, output)
        self.assertIn("larger than", output)

    def test_missing_schema_is_refused(self):
        schemas = self.copy_schemas()
        os.remove(os.path.join(schemas, "aegisq-diff.v1.schema.json"))
        code, output = self.run_main(self.write(minimal_diff()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("aegisq-diff.v1.schema.json", output)

    def test_schema_with_external_ref_is_refused(self):
        schemas = self.copy_schemas()
        path = os.path.join(schemas, "aegisq-diff.v1.schema.json")
        with open(path, encoding="utf-8") as fh:
            schema = json.load(fh)
        schema["properties"]["tool"] = {"$ref": "https://example.invalid/tool.json"}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(schema, fh)
        code, output = self.run_main(self.write(minimal_diff()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("self-contained", output)

    def test_invalid_schema_is_refused(self):
        schemas = self.copy_schemas()
        path = os.path.join(schemas, "aegisq-diff.v1.schema.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"type": 12}, fh)
        code, output = self.run_main(self.write(minimal_diff()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("not a valid JSON Schema", output)


if __name__ == "__main__":
    unittest.main()
