#!/usr/bin/env python3
"""Tests for scripts/validate_cbom.py.

Run: python3 scripts/tests/test_validate_cbom.py   (needs jsonschema and referencing)

The validator must work with the network disabled, read only the vendored
schemas in schemas/cyclonedx/, and refuse to run when a schema does not match
its pinned SHA-256.
"""

import contextlib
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
SCRIPT = os.path.join(REPO, "scripts", "validate_cbom.py")
VENDORED = os.path.join(REPO, "schemas", "cyclonedx")

# Import the script as a module without leaving __pycache__ in scripts/.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("validate_cbom", SCRIPT)
validate_cbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validate_cbom)


def minimal_bom(**extra):
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/rsa-2048",
                "name": "RSA-2048",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}},
            }
        ],
        "dependencies": [{"ref": "crypto/algorithm/rsa-2048", "dependsOn": []}],
    }
    bom.update(extra)
    return bom


def no_network(*_args, **_kwargs):
    raise AssertionError("validate_cbom.py attempted network access")


@contextlib.contextmanager
def network_disabled():
    with mock.patch.object(socket.socket, "connect", no_network), mock.patch.object(
        socket, "create_connection", no_network
    ), mock.patch.object(socket, "getaddrinfo", no_network):
        yield


class ValidateCbomTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aegisq-cbom-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write_bom(self, bom, name="bom.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(bom, fh)
        return path

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with network_disabled(), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = validate_cbom.main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def copy_schemas(self):
        target = os.path.join(self.tmp, "schemas")
        shutil.copytree(VENDORED, target)
        return target

    def test_default_schema_dir_is_the_vendored_copy(self):
        self.assertEqual(os.path.realpath(validate_cbom.DEFAULT_SCHEMA_DIR), os.path.realpath(VENDORED))

    def test_vendored_schemas_match_their_pinned_hashes(self):
        with network_disabled():
            schemas = validate_cbom.load_schemas(VENDORED)
        self.assertEqual(sorted(schemas), sorted(validate_cbom.FILES))

    def test_valid_bom_passes_offline(self):
        code, output = self.run_main(self.write_bom(minimal_bom()))
        self.assertEqual(code, 0, output)
        self.assertIn("OK:", output)

    def test_schema_violation_fails(self):
        code, output = self.run_main(self.write_bom(minimal_bom(bomFormat="SPDX")))
        self.assertEqual(code, 1, output)
        self.assertIn("schema:", output)

    def test_key_material_value_fails(self):
        bom = minimal_bom()
        bom["components"].append(
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/key/1",
                "name": "private key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": "private-key", "value": "redacted"},
                },
            }
        )
        code, output = self.run_main(self.write_bom(bom))
        self.assertEqual(code, 1, output)
        self.assertIn("key material", output)

    def test_duplicate_and_dangling_refs_fail(self):
        bom = minimal_bom()
        bom["components"].append(dict(bom["components"][0]))
        bom["dependencies"].append({"ref": "crypto/missing", "dependsOn": []})
        code, output = self.run_main(self.write_bom(bom))
        self.assertEqual(code, 1, output)
        self.assertIn("duplicate bom-ref", output)
        self.assertIn("dangling dependency ref", output)

    def test_dependency_on_the_metadata_component_is_not_dangling(self):
        # An SBOM (cargo-cyclonedx) names the described crate in
        # metadata.component and lists its dependencies under that bom-ref.
        bom = minimal_bom(
            metadata={
                "component": {
                    "type": "application",
                    "bom-ref": "app#1.0",
                    "name": "app",
                    "components": [{"type": "application", "bom-ref": "app#1.0 bin-target-0", "name": "app"}],
                }
            }
        )
        bom["dependencies"].append({"ref": "app#1.0", "dependsOn": ["crypto/algorithm/rsa-2048"]})
        bom["dependencies"].append({"ref": "app#1.0 bin-target-0", "dependsOn": []})
        code, output = self.run_main(self.write_bom(bom))
        self.assertEqual(code, 0, output)
        # Still dangling: a ref that neither a component nor the metadata component defines.
        bom["dependencies"].append({"ref": "app#2.0", "dependsOn": []})
        code, output = self.run_main(self.write_bom(bom))
        self.assertEqual(code, 1, output)
        self.assertIn("dangling dependency ref: app#2.0", output)
        # A component reusing the metadata component's bom-ref is a duplicate.
        bom["dependencies"].pop()
        bom["components"].append({"type": "library", "bom-ref": "app#1.0", "name": "app"})
        code, output = self.run_main(self.write_bom(bom))
        self.assertEqual(code, 1, output)
        self.assertIn("duplicate bom-ref: app#1.0", output)

    def test_dependency_on_a_service_is_not_dangling(self):
        bom = minimal_bom(services=[{"bom-ref": "ai/ai-endpoint/-/api.openai.com", "name": "api.openai.com"}])
        bom["dependencies"].append({"ref": "crypto/algorithm/rsa-2048", "dependsOn": ["ai/ai-endpoint/-/api.openai.com"]})
        code, output = self.run_main(self.write_bom(bom))
        self.assertEqual(code, 0, output)
        self.assertIn("1 services", output)

    def aibom(self):
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "bom-ref": "subject",
                    "name": "app",
                    "properties": [{"name": "aegisq:ai.credential", "value": "openai:ai.cred.openai@.env:3"}],
                }
            },
            "components": [
                {"type": "library", "bom-ref": "ai/ai-sdk/pypi/openai", "name": "openai"},
                {"type": "machine-learning-model", "bom-ref": "ai/ai-model/-/gpt-4o", "name": "gpt-4o"},
            ],
            "services": [
                {
                    "bom-ref": "ai/ai-endpoint/-/api.openai.com",
                    "name": "api.openai.com",
                    "endpoints": ["https://api.openai.com"],
                    "x-trust-boundary": True,
                }
            ],
            "dependencies": [{"ref": "subject", "dependsOn": ["ai/ai-sdk/pypi/openai", "ai/ai-endpoint/-/api.openai.com"]}],
        }

    def test_aibom_invariants(self):
        code, output = self.run_main("--aibom", self.write_bom(self.aibom()))
        self.assertEqual(code, 0, output)
        cases = [
            (lambda b: b["components"][1].update(modelCard={"modelParameters": {}}), "modelCard present"),
            (lambda b: b["services"][0].update(data=[{"flow": "outbound", "classification": "PII"}]), "service data"),
            (
                lambda b: b["components"][0].update(
                    cryptoProperties={"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}}
                ),
                "cryptoProperties present",
            ),
            (
                lambda b: b["metadata"]["component"]["properties"][0].update(value="sk-proj-not-a-location"),
                "malformed aegisq:ai.credential",
            ),
        ]
        for change, message in cases:
            bom = self.aibom()
            change(bom)
            code, output = self.run_main("--aibom", self.write_bom(bom))
            self.assertEqual(code, 1, output)
            self.assertIn(message, output)
            # Without --aibom these are not AIBOM invariants (a CBOM has
            # cryptoProperties; other tools' BOMs may have model cards).
            if message != "cryptoProperties present":
                code, output = self.run_main(self.write_bom(bom))
                self.assertNotIn(message, output)

    def test_tampered_schema_is_refused(self):
        schemas = self.copy_schemas()
        path = os.path.join(schemas, "spdx.schema.json")
        with open(path, "rb") as fh:
            data = fh.read()
        # Still valid JSON, so only the hash check can catch it.
        with open(path, "wb") as fh:
            fh.write(data.rstrip() + b"\n\n")
        code, output = self.run_main(self.write_bom(minimal_bom()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("SHA-256 mismatch", output)
        self.assertIn("spdx.schema.json", output)

    def test_missing_schema_is_refused(self):
        schemas = self.copy_schemas()
        os.remove(os.path.join(schemas, "jsf-0.82.schema.json"))
        code, output = self.run_main(self.write_bom(minimal_bom()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("jsf-0.82.schema.json", output)

    def test_missing_sha256sums_is_refused(self):
        schemas = self.copy_schemas()
        os.remove(os.path.join(schemas, "SHA256SUMS"))
        code, output = self.run_main(self.write_bom(minimal_bom()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("SHA256SUMS", output)

    def test_schema_not_listed_in_sha256sums_is_refused(self):
        schemas = self.copy_schemas()
        sums = os.path.join(schemas, "SHA256SUMS")
        with open(sums, encoding="utf-8") as fh:
            lines = [l for l in fh if "bom-1.6.schema.json" not in l]
        with open(sums, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
        code, output = self.run_main(self.write_bom(minimal_bom()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("bom-1.6.schema.json", output)

    def test_path_in_sha256sums_is_refused(self):
        schemas = self.copy_schemas()
        with open(os.path.join(schemas, "SHA256SUMS"), "a", encoding="utf-8") as fh:
            fh.write("0" * 64 + "  ../outside.json\n")
        code, output = self.run_main(self.write_bom(minimal_bom()), "--schema-dir", schemas)
        self.assertEqual(code, 2, output)
        self.assertIn("SHA256SUMS", output)

    def test_malformed_cbom_fails_cleanly(self):
        path = os.path.join(self.tmp, "broken.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('{"bomFormat": "CycloneDX", ')
        code, output = self.run_main(path)
        self.assertEqual(code, 2, output)
        self.assertIn("error:", output)

    def test_non_object_cbom_fails_cleanly(self):
        code, output = self.run_main(self.write_bom([1, 2, 3]))
        self.assertEqual(code, 1, output)
        self.assertIn("INVALID", output)

    def test_oversized_cbom_is_refused(self):
        path = self.write_bom(minimal_bom())
        with mock.patch.object(validate_cbom, "MAX_CBOM_BYTES", 16):
            code, output = self.run_main(path)
        self.assertEqual(code, 2, output)
        self.assertIn("larger than", output)


if __name__ == "__main__":
    unittest.main()
