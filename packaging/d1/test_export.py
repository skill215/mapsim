# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Offline regression for Docker save with and without cached source annotations.
# SPDX-AI-Date: 2026-12-26

import io
import json
import tarfile
import unittest

from build import locked_export, sha


DIGEST = "sha256:" + "a" * 64
REPO = "example/mapsim"


def exported(source=None, payload=b"layer", digest=DIGEST):
    annotations = {"name": "x" * 350}
    if source:
        annotations["containerd.io/distribution.source.docker.io"] = source
    index = {"manifests": [{"digest": digest, "annotations": annotations}]}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in (("index.json", json.dumps(index, separators=(",", ":")).encode()),
                           ("payload", payload)):
            item = tarfile.TarInfo(name)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
        end = tar.offset
    # Docker appends two end blocks without Python tarfile's record padding.
    return buf.getvalue()[:end + 1024]


class ExportTest(unittest.TestCase):
    def setUp(self):
        self.original = exported()
        self.lock = {"dockerId": DIGEST, "archiveSha256": sha(self.original)}

    def test_exact_and_pulled(self):
        pulled = exported(REPO)
        self.assertEqual(len(pulled), len(self.original) + 512)
        for data in (self.original, pulled):
            self.assertEqual(locked_export(data, self.lock, REPO), self.original)

    def test_unapproved_changes(self):
        for data in (exported("another/mapsim"), exported(REPO, payload=b"other"),
                     exported(REPO, digest="sha256:" + "b" * 64), exported(payload=b"other")):
            with self.assertRaises(ValueError):
                locked_export(data, self.lock, REPO)


if __name__ == "__main__":
    unittest.main()
