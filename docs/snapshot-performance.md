# Snapshot I/O and consistency

[PR #33](https://github.com/labazhou2024/chatlog-keeper/pull/33) highlighted the cost of preparing large snapshots. The changes described here are an independent optimization of ordinary file reads. They use the existing copy backends. They do not include the PR's Linux clone operation or native build changes.

## What changes

An edge fingerprint still hashes the whole file through 8 KiB and otherwise the first and last 4 KiB. Matching the read buffer to one edge limits read-ahead. When the two samples touch, a single read replaces two reads and a seek.

In the ordinary snapshot path, the opening signature determines which sidecars belong to a copy. A file that appears and disappears between two matching signatures cannot join that set. If an expected member disappears before copying, the reader retries. The Windows locked fallback keeps its existing procedure.

An aggregate snapshot stops checking a failed attempt at the first mismatched family. The next attempt checks and copies every family again. A successful attempt still requires matching opening and closing signatures for every family. Edge samples cannot detect every possible interior change to a file.

## Synthetic measurements

Windows with CPython 3.9.13, regular files, one fingerprint per row. Byte counts use the change in the underlying raw file offset across each read, excluding seeks. These are bytes returned to the Python buffering layer. OS caching, storage traffic, total copy time and application startup time were outside the measurement.

| File size | Previous raw bytes | Current raw bytes | Previous read / seek calls | Current read / seek calls |
| --- | ---: | ---: | ---: | ---: |
| 4,096 B | 4,096 | 4,096 | 1 / 0 | 1 / 0 |
| 4,097 B | 4,097 | 4,097 | 2 / 1 | 1 / 0 |
| 8,192 B | 8,192 | 8,192 | 2 / 1 | 1 / 0 |
| 32 KiB | 12,288 | 8,192 | 2 / 1 | 2 / 1 |
| 1 MiB | 12,288 | 8,192 | 2 / 1 | 2 / 1 |

The previous byte counts depend on the platform's default buffer. With eight families and one change to the first family before the closing check, the former full-pass algorithm required 32 family signatures over two attempts. The new test counts 25, consisting of 8 opening checks, 1 failed closing check and 16 checks on the successful retry.

Run the synthetic checks from the repository root.

```sh
python -m pytest -q tests/test_snapshot.py -k "fingerprint_keeps or sidecar_membership or checking_invalid_sets"
```
