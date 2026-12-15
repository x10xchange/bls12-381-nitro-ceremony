"""Download Filecoin challenge_19. verify-kzg authenticates both full-file digests."""

import json
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

CHUNK = 256 * 1024 * 1024
ATTEMPTS = 6


def fetch_range(url, size, start, target):
    length = min(CHUNK, size - start)
    span = f"{start}-{start + length - 1}"
    part = target.with_suffix(f".{start}")
    for attempt in range(1, ATTEMPTS + 1):
        result = subprocess.run([
            "curl", "--disable", "--http1.1", "--fail", "--silent", "--show-error",
            "--location", "--proto", "=https", "--connect-timeout", "30",
            "--speed-limit", "65536", "--speed-time", "90", "--max-time", "600",
            "--range", span, "--max-filesize", str(length), "--output", str(part),
            "--write-out", "%{response_code} %header{content-range}", url,
        ], capture_output=True, text=True)
        received = part.stat().st_size if part.exists() else 0
        if (result.returncode == 0 and received == length
                and result.stdout == f"206 bytes {span}/{size}"):
            # Separate file handles write disjoint ranges, regardless of completion order.
            with part.open("rb") as src, target.open("r+b") as dst:
                dst.seek(start)
                shutil.copyfileobj(src, dst, 1024 * 1024)
            part.unlink()
            return length
        print(f"Range {span} attempt {attempt}/{ATTEMPTS} failed: curl={result.returncode} "
              f"response={result.stdout!r} bytes={received}/{length} {result.stderr.strip()!r}")
        part.unlink(missing_ok=True)
        if attempt < ATTEMPTS:
            time.sleep(2 ** attempt)
    raise RuntimeError(f"Failed to download range {span}")


def download(url, size, output):
    started = time.monotonic()
    done = 0
    # Keep at most four extra chunks on disk and publish only the complete file.
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        target = Path(work) / "accumulator"
        target.touch()
        pool = ThreadPoolExecutor(max_workers=4)
        try:
            jobs = [pool.submit(fetch_range, url, size, start, target)
                    for start in range(0, size, CHUNK)]
            for i, job in enumerate(as_completed(jobs), 1):
                done += job.result()
                rate = done / (1024 * 1024) / (time.monotonic() - started)
                print(f"{i}/{len(jobs)} ranges, {done}/{size} bytes "
                      f"({100 * done // size}%), {rate:.1f} MiB/s average")
        finally:
            pool.shutdown(cancel_futures=True)
        if done != size or target.stat().st_size != size:
            raise RuntimeError("Incomplete Filecoin accumulator")
        target.replace(output)


if __name__ == "__main__":
    mirror = json.loads(Path("coordinator/filecoin-phase1.json").read_text())["mirror"]
    total = json.loads(Path("coordinator/kzg-inputs.json").read_text())["source_bytes"]
    download(mirror, total, Path(sys.argv[1]))
