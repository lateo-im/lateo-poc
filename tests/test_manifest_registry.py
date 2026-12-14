"""Registry consumer for the manifest-registry.json inventory (design §17).

This is the only consumer of manifest-registry.json. It verifies the
executable inventory equation of the approved vector migration plan:

- with ``D`` the JSON files in the vector directory, ``P`` the protocol
  manifests (``D`` without the registry itself) and ``R`` the registered
  manifests, ``R = P`` — every JSON file other than the registry is
  registered, every registered manifest exists, and the registry never
  registers itself;
- exactly one ratchet manifest is active: ``ratchet-v2.json``;
- every active manifest retains at least one registered behavioral
  consumer, and no archived manifest has one;
- every archived manifest matches its recorded SHA-256 digest byte for
  byte, so any edit to a published expectation fails the suite.

Active manifests' digests are recorded at registration and enforced only at
archival, because active manifests legitimately gain vectors; the registry
file itself is administrative state, not a protocol object, and is not
digest-pinned.
"""
import hashlib
import json
import unittest

from vector_support import VECTOR_FILES, VECTOR_ROOT

REGISTRY_FILE = "manifest-registry.json"
REGISTRY_FORMAT = "lateo-robust-manifest-registry"
REGISTRY_VERSION = 1

# Behavioral consumers registered per active component. A manifest without
# a registered consumer fails the suite; an archived manifest with one does
# too. The mapping pairs the active component with the test module that
# executes its cases and with vector_support's active file mapping.
CONSUMERS = {
    "deterministic-cbor": "tests.test_vectors",
    "h256": "tests.test_vectors",
    "hkdf": "tests.test_vectors",
    "combiner": "tests.test_vectors",
    "merkle": "tests.test_vectors",
    "padding": "tests.test_vectors",
    "aead": "tests.test_vectors",
    "handshake": "tests.test_handshake_vectors",
    "ratchet": "tests.test_ratchet_vectors",
}


def _load_registry() -> dict:
    with (VECTOR_ROOT / REGISTRY_FILE).open(encoding="utf-8") as stream:
        return json.load(stream)


class ManifestRegistryTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.registry = _load_registry()

    def test_registry_envelope(self):
        self.assertEqual(self.registry["format"], REGISTRY_FORMAT)
        self.assertEqual(self.registry["version"], REGISTRY_VERSION)
        self.assertIn("notice", self.registry)

    def test_registered_equals_protocol_files(self):
        # R = P, in both directions, with the registry itself excluded.
        directory = {path.name for path in VECTOR_ROOT.glob("*.json")}
        entries = self.registry["manifests"]
        registered = {entry["file"] for entry in entries}
        self.assertEqual(len(registered), len(entries))
        self.assertEqual(registered, directory - {REGISTRY_FILE})
        self.assertNotIn(REGISTRY_FILE, registered)

    def test_entry_shape(self):
        for entry in self.registry["manifests"]:
            with self.subTest(file=entry["file"]):
                self.assertIn(entry["status"], {"active", "archived"})
                self.assertRegex(entry["file"], r"^[a-z0-9-]+\.json$")
                self.assertRegex(
                    entry["sha256"], r"^[0-9a-f]{64}$"
                )
                if entry["status"] == "archived":
                    self.assertRegex(
                        entry["successor"], r"^[a-z0-9-]+\.json$"
                    )
                    self.assertTrue(entry["reason"])

    def test_exactly_one_active_ratchet_manifest(self):
        active_ratchet = {
            entry["file"]
            for entry in self.registry["manifests"]
            if entry["status"] == "active" and entry["component"] == "ratchet"
        }
        self.assertEqual(active_ratchet, {"ratchet-v2.json"})

    def test_active_manifests_have_behavioral_consumers(self):
        # Every active component maps to a registered consumer, and the
        # suite's active file mapping is exactly the registered active file.
        active = {
            entry["component"]: entry["file"]
            for entry in self.registry["manifests"]
            if entry["status"] == "active"
        }
        self.assertEqual(set(active), set(CONSUMERS))
        self.assertEqual(active, VECTOR_FILES)

    def test_archived_manifests_have_no_behavioral_consumer(self):
        # The behavioral consumers map components to the ACTIVE manifest;
        # an archived file must never be the one a consumer executes.
        archived = {
            entry["file"]
            for entry in self.registry["manifests"]
            if entry["status"] == "archived"
        }
        self.assertFalse(archived & set(VECTOR_FILES.values()))
        for entry in self.registry["manifests"]:
            if entry["status"] == "archived":
                self.assertNotEqual(
                    VECTOR_FILES.get(entry["component"]), entry["file"]
                )

    def test_archived_manifests_are_digest_frozen(self):
        for entry in self.registry["manifests"]:
            if entry["status"] != "archived":
                continue
            with self.subTest(file=entry["file"]):
                data = (VECTOR_ROOT / entry["file"]).read_bytes()
                self.assertEqual(
                    hashlib.sha256(data).hexdigest(), entry["sha256"]
                )

    def test_active_manifest_digests_are_recorded(self):
        # Informational at registration, enforced at archival: active
        # manifests legitimately gain vectors (design §17).
        for entry in self.registry["manifests"]:
            if entry["status"] != "active":
                continue
            with self.subTest(file=entry["file"]):
                self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main(verbosity=2)
