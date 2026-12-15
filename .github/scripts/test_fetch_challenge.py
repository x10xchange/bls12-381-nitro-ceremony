import tempfile
import unittest
from collections import Counter
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import fetch_challenge as fetch


class DownloadTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.output = Path(work.name) / "challenge_19"
        self.data = b"aaaabbbbcc"
        self.calls = Counter()
        self.enterContext(patch.object(fetch, "CHUNK", 4))
        self.enterContext(patch("fetch_challenge.time.sleep"))
        self.enterContext(patch("fetch_challenge.subprocess.run", self.curl))

    def curl(self, cmd, **kwargs):
        self.assertIn("--http1.1", cmd)
        span = cmd[cmd.index("--range") + 1]
        start, end = map(int, span.split("-"))
        self.calls[start] += 1
        part = Path(cmd[cmd.index("--output") + 1])
        self.assertFalse(part.exists())
        part.write_bytes(self.data[start:end + 1])
        return self.response(cmd, start, part, f"206 bytes {span}/{len(self.data)}")

    def test_retry_only_interrupted_range(self):
        def response(cmd, start, part, header):
            if start == 4 and self.calls[start] == 1:
                part.write_bytes(b"bb")
                return CompletedProcess(cmd, 18, header, "partial transfer")
            return CompletedProcess(cmd, 0, header, "")

        self.response = response
        fetch.download("https://example.invalid", len(self.data), self.output)
        self.assertEqual(self.calls, {0: 1, 4: 2, 8: 1})
        self.assertEqual(self.output.read_bytes(), self.data)

    def test_reject_incorrect_range_or_length(self):
        for bad in ("200", "206 bytes 4-7/10", "206 bytes 0-3/11", "short"):
            with self.subTest(bad=bad):
                self.calls.clear()

                def response(cmd, start, part, header):
                    if start == 0:
                        if bad == "short":
                            part.write_bytes(b"a")
                        else:
                            header = bad
                    return CompletedProcess(cmd, 0, header, "")

                self.response = response
                with self.assertRaisesRegex(RuntimeError, "range 0-3"):
                    fetch.download("https://example.invalid", len(self.data), self.output)
                self.assertEqual(self.calls[0], fetch.ATTEMPTS)
                self.assertEqual(list(self.output.parent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
