<img src="assets/logo.png" height="200px">

# opentimestamps-nim

A pure-Nim implementation of [OpenTimestamps](https://opentimestamps.org) — a
client and library for creating and verifying trustless Bitcoin-backed
timestamps. The binary format is byte-for-byte compatible with the reference
Python client (proofs round-trip in both directions).

Luciano Federico Pereira

## Features

- Full `.ots` detached-proof serialization / deserialization
- Operations: `append`, `prepend`, `sha1`, `ripemd160`, `sha256`, `keccak256`
- Attestations: pending (calendar), Bitcoin block header; Litecoin / Ethereum /
  unknown are parsed and displayed
- Calendar HTTP client (stamp + upgrade)
- Bitcoin verification via **Bitcoin Core JSON-RPC** (default, like the Python
  client) with automatic fallback to a **block explorer** (blockstream.info)
- A `ots` CLI: `stamp`, `upgrade`, `verify`, `info`, `canon`
- **Canonical-JSON mode** so timestamps survive cosmetic reformatting

## Requirements

- Nim ≥ 2.0, OpenSSL (for HTTPS), and the [`nimcrypto`](https://github.com/cheatfate/nimcrypto) package.

## Build

```sh
nimble install nimcrypto
nim c -d:ssl -d:release -o:bin/ots src/ots.nim
# or, as a nimble package:
nimble build
nimble test
```

## CLI usage

```sh
# Timestamp a file -> writes document.pdf.ots
ots stamp document.pdf

# Show the structure of a proof
ots info document.pdf.ots

# Complete pending attestations once the calendars have confirmed (~a few hours)
ots upgrade document.pdf.ots

# Verify against Bitcoin
ots verify document.pdf.ots                 # local Bitcoin Core, else explorer
ots verify --explorer document.pdf.ots      # force blockstream.info
ots verify --bitcoin-node http://127.0.0.1:8332 --rpc-user u --rpc-password p document.pdf.ots
```

The proof is just bytes, so it can live as a `FILE.ots` *or* as a base64 string
you store in a database column, an API response, or a `meta` field:

```sh
PROOF=$(ots stamp --armor data.json)         # base64 proof to stdout
ots verify --proof "$PROOF" -f data.json     # verify straight from the string
```

A worked example (already confirmed on-chain) lives in `examples/`:

```sh
ots verify --explorer examples/hello-world.txt.ots
# SUCCESS! Bitcoin block 358391 attests existence as of 2015-05-28T15:41:18Z UTC
```

### Timestamping JSON (or any re-serializable data)

OpenTimestamps timestamps **bytes, not meaning** — the same JSON document has
many byte encodings (whitespace, key order, escape style), each with a different
hash. If you stamp `data.json` and later reformat it, the proof stops verifying.

Two safe approaches:

1. **Commit canonical JSON, then stamp raw bytes** (recommended). Make the
   canonical form your storage format, so nothing can reformat it later:

   ```sh
   ots canon data.json -o data.json     # rewrite in canonical form
   ots stamp data.json                  # plain stamp; bytes are now stable
   ```

2. **Hash the canonical form on the fly** with `-j` / `--canonical-json`. The
   file can then be reformatted and still verify, as long as you pass `-j` to
   both commands:

   ```sh
   ots stamp  -j data.json
   # ...later, even after pretty-printing / reordering keys...
   ots verify -j data.json.ots
   ```

The canonicaliser normalises whitespace, sorts object keys, rejects duplicate
keys, and canonicalises string escaping. **Numbers are preserved verbatim** (no
IEEE-754 round-trip), so large integers and exact decimals are never corrupted —
unlike full RFC 8785 / JCS. The trade-off: if some tool *re-formats* a number
(`1e3` → `1000.0`), re-canonicalise before verifying.

#### pandas / CPython number churn

pandas reshuffles number *formatting* constantly: a column written as ints one
run becomes `float64` (`5` → `5.0`) the moment a NaN appears, `to_json` emits
`1e3` where you wrote `1000`, and so on. Add `--normalize-numbers` (implies
`-j`) to collapse numerically-equal numbers to one canonical decimal, computed
with integer/string math so precision is never lost:

```sh
ots stamp  --normalize-numbers records.json
ots verify --normalize-numbers records.json.ots   # tolerant of 1 <-> 1.0 <-> 1e0
```

| Input | Canonical (`--normalize-numbers`) |
| --- | --- |
| `1`, `1.0`, `1e0`, `1.00` | `1` |
| `1.50` | `1.5` |
| `1e3` | `1000` |
| `9007199254740993` | `9007199254740993` (exact, no float) |

**This cannot recover precision a producer already discarded.** pandas
`to_json` rounds floats to `double_precision` (default **10** decimals) *before
you ever see the bytes*. Pin it (`double_precision=15`) and, for anything where
exactness matters (IDs, money), **keep it out of float entirely** — store as an
int or a decimal *string*. Also pass `allow_nan=False` so a stray `NaN` is a
loud error rather than a silent `null` that flips your signature.

> OpenTimestamps proves *when* a document existed, not *who* made it. For
> authorship, pair it with a digital signature.

### How Bitcoin headers are obtained

Like the reference client, verification looks up the block at the attested
height and compares its merkle root to the attested commitment. By default it
talks to a local Bitcoin Core node over JSON-RPC (reading credentials from
`--rpc-user`/`--rpc-password` or `~/.bitcoin/.cookie`); if no node is reachable
it falls back to the blockstream.info REST API. Both backends normalise the
merkle root to internal byte order before comparison.

## Library usage

```nim
import opentimestamps
import opentimestamps/client

# Stamp
let det = stamp(readFile("doc.pdf").toBytes)
writeFile("doc.pdf.ots", det.serializeBytes().toStr)

# Verify
let f = deserializeDetached(readFile("doc.pdf.ots").toBytes)
let results = verify(f.timestamp, newExplorerBackend())
for r in results:
  echo r.status, " ", r.message
```

## Layout

| Module | Responsibility |
| --- | --- |
| `opentimestamps/serialize` | varuint / varbytes codec + read/write contexts |
| `opentimestamps/ops` | operations and their tags |
| `opentimestamps/notary` | time attestations |
| `opentimestamps/timestamp` | proof tree + detached `.ots` container |
| `opentimestamps/calendar` | remote calendar HTTP client |
| `opentimestamps/bitcoin` | block-header backends (Core RPC / explorer) |
| `opentimestamps/verify` | attestation verification |
| `opentimestamps/client` | high-level `stamp` / `upgrade` |
| `ots` | command-line interface |

## Notes & limitations

- Multiple files are stamped independently (one calendar round-trip each),
  rather than aggregated into a single submission merkle tree.
- Litecoin and Ethereum attestations are parsed and shown but not verified.
- This is an independent implementation; verify anything important against the
  reference client before relying on it.

## License

LGPL-3.0-or-later, matching the reference OpenTimestamps projects.
