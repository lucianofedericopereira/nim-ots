## ots — OpenTimestamps command-line client.
##
##   ots stamp   FILE...            create FILE.ots timestamp proofs
##   ots upgrade FILE.ots...        complete pending proofs from calendars
##   ots verify  FILE.ots           verify a proof against the Bitcoin blockchain
##   ots info    FILE.ots           dump the structure of a proof

import std/[os, strutils, sequtils, times, base64]
import nimcrypto
import opentimestamps
import opentimestamps/[client, canonical_json]

const Usage = """
ots — OpenTimestamps client (Nim)

Usage:
  ots stamp   [options] FILE...        Timestamp files, writing FILE.ots
  ots upgrade FILE.ots...              Upgrade pending timestamps from calendars
  ots verify  [options] FILE.ots       Verify a timestamp against Bitcoin
  ots info    FILE.ots                 Show the structure of a timestamp
  ots canon   FILE [-o OUT]            Emit canonical JSON (for committing)

Stamp options:
  -c, --calendar URL    Use calendar URL (repeatable; overrides defaults)
  -m N                  Require at least N calendar responses (default 1)
  -j, --canonical-json  Hash the canonical JSON form (survives reformatting)
  --normalize-numbers   Also collapse equal numbers (1==1.0==1e3); for pandas
  --exclude PTR         Drop a JSON Pointer before hashing (repeatable), e.g.
                        --exclude /meta to sign the payload but not metadata
  --armor               Print the proof as a base64 string instead of FILE.ots

Verify options:
  -f, --file FILE       Hash FILE instead of stripping the .ots suffix
  --proof B64           Read the proof from a base64 string (needs -f)
  -j, --canonical-json  Canonicalise JSON before hashing (match `stamp -j`)
  --normalize-numbers   Match `stamp --normalize-numbers`
  --exclude PTR         Match `stamp --exclude` (must be identical)
  --bitcoin-node URL    Verify via a Bitcoin Core RPC endpoint
  --rpc-user USER       RPC username (or use ~/.bitcoin/.cookie)
  --rpc-password PASS   RPC password
  --explorer            Verify via a block explorer (blockstream.info)
  --explorer-url URL    Verify via a specific block-explorer API base URL

General:
  -h, --help            Show this help
"""

proc die(msg: string) =
  stderr.writeLine "ots: " & msg
  quit(1)

proc readBytesFile(path: string): seq[byte] =
  if not fileExists(path):
    die("no such file: " & path)
  let s = readFile(path)
  result = newSeq[byte](s.len)
  for i, c in s: result[i] = byte(c)

proc readDigestInput(path: string, canonical, normNumbers: bool,
                     exclude: seq[string] = @[]): seq[byte] =
  ## Read a file as the bytes to be hashed, optionally canonicalising JSON.
  if not fileExists(path):
    die("no such file: " & path)
  let s = readFile(path)
  let bytes = if canonical:
      try: canonicalizeJson(s, normNumbers, exclude)
      except CanonError as e: die("not valid JSON: " & path & ": " & e.msg); ""
    else: s
  result = newSeq[byte](bytes.len)
  for i, c in bytes: result[i] = byte(c)

proc writeBytesFile(path: string, data: seq[byte]) =
  writeFile(path, toStr(data))

# ---------------------------------------------------------------------------

proc cmdStamp(args: seq[string]) =
  var files: seq[string] = @[]
  var calendars: seq[string] = @[]
  var exclude: seq[string] = @[]
  var minCal = 1
  var canonical = false
  var normNumbers = false
  var armor = false
  var i = 0
  while i < args.len:
    case args[i]
    of "-c", "--calendar":
      inc i; calendars.add args[i]
    of "-m":
      inc i; minCal = parseInt(args[i])
    of "-j", "--canonical-json":
      canonical = true
    of "--normalize-numbers":
      canonical = true; normNumbers = true
    of "--exclude":
      inc i; canonical = true; exclude.add args[i]
    of "--armor":
      armor = true
    else:
      files.add args[i]
    inc i
  if files.len == 0: die("stamp: no files given")
  let cals = if calendars.len > 0: calendars else: @DefaultCalendars
  if exclude.len > 0 or normNumbers:
    stderr.writeLine "Note: `verify` must use the same " &
      (if normNumbers: "--normalize-numbers " else: "") &
      exclude.mapIt("--exclude " & it).join(" ")

  for f in files:
    let outPath = f & ".ots"
    if not armor and fileExists(outPath):
      die("already exists, refusing to overwrite: " & outPath)
    let data = readDigestInput(f, canonical, normNumbers, exclude)
    stderr.writeLine "Submitting " & f & " to " & $cals.len & " calendar(s)..."
    try:
      let det = stamp(data, cals, minCal)
      if armor:
        # Print the proof as a base64 string instead of writing FILE.ots.
        echo encode(toStr(det.serializeBytes()))
      else:
        writeBytesFile(outPath, det.serializeBytes())
        echo "Wrote " & outPath
    except CatchableError as e:
      die("stamp " & f & ": " & e.msg)

proc cmdUpgrade(args: seq[string]) =
  if args.len == 0: die("upgrade: no .ots files given")
  for path in args:
    var det = deserializeDetached(readBytesFile(path))
    if det.timestamp.isComplete():
      echo path & ": already complete"
      continue
    let (n, errs) = upgrade(det)
    if n > 0:
      # back up the old proof, then overwrite
      moveFile(path, path & ".bak")
      writeBytesFile(path, det.serializeBytes())
      echo path & ": upgraded (" & $n & " attestation(s)); backup at " & path & ".bak"
    else:
      echo path & ": not upgraded yet" &
        (if errs.len > 0: " (" & errs.join("; ") & ")" else: "")

proc chooseBackend(nodeUrl, rpcUser, rpcPass, explorer: string): tuple[b: BitcoinBackend, fallback: bool] =
  if explorer.len > 0:
    (newExplorerBackend(explorer), false)
  elif nodeUrl.len > 0 or rpcUser.len > 0:
    (newCoreBackend(if nodeUrl.len > 0: nodeUrl else: "http://127.0.0.1:8332",
                    rpcUser, rpcPass), false)
  else:
    # Default: try a local Bitcoin Core node, fall back to a block explorer.
    (newCoreBackend(), true)

proc cmdVerify(args: seq[string]) =
  var otsPath = ""
  var target = ""
  var proofB64 = ""
  var exclude: seq[string] = @[]
  var canonical = false
  var normNumbers = false
  var nodeUrl, rpcUser, rpcPass, explorer = ""
  var i = 0
  while i < args.len:
    case args[i]
    of "-f", "--file": inc i; target = args[i]
    of "--proof": inc i; proofB64 = args[i]
    of "-j", "--canonical-json": canonical = true
    of "--normalize-numbers": canonical = true; normNumbers = true
    of "--exclude": inc i; canonical = true; exclude.add args[i]
    of "--bitcoin-node": inc i; nodeUrl = args[i]
    of "--rpc-user": inc i; rpcUser = args[i]
    of "--rpc-password": inc i; rpcPass = args[i]
    of "--explorer": explorer = "https://blockstream.info/api"
    of "--explorer-url": inc i; explorer = args[i]
    else: otsPath = args[i]
    inc i

  var det: DetachedTimestampFile
  if proofB64.len > 0:
    # Proof supplied as a base64 string (from `stamp --armor`); -f is required.
    if target.len == 0:
      die("verify: --proof needs the data file too; pass -f FILE")
    try:
      det = deserializeDetached(toBytes(decode(proofB64.strip())))
    except CatchableError as e:
      die("verify: bad --proof string: " & e.msg)
  else:
    if otsPath.len == 0: die("verify: no .ots file or --proof given")
    if target.len == 0:
      if not otsPath.endsWith(".ots"):
        die("verify: cannot infer target file; pass -f FILE")
      target = otsPath[0 ..< otsPath.len - 4]
    det = deserializeDetached(readBytesFile(otsPath))

  # Confirm the proof actually commits to the target file.
  let actual = det.fileHashOp.call(readDigestInput(target, canonical, normNumbers, exclude))
  if actual != det.fileDigest:
    die("digest mismatch: " & target & " does not match the proof\n" &
        "  proof:  " & toHex(det.fileDigest).toLowerAscii & "\n" &
        "  actual: " & toHex(actual).toLowerAscii)
  echo "File " & det.fileHashOp.name & " digest matches proof."

  var (backend, fallback) = chooseBackend(nodeUrl, rpcUser, rpcPass, explorer)
  stderr.writeLine "Verifying via " & backend.describe() & " ..."
  var results = verify(det.timestamp, backend)

  # If the local node was unreachable, retry with a public explorer.
  if fallback:
    var allErrored = true
    var sawBitcoin = false
    for r in results:
      if r.attestation.kind == atBitcoin:
        sawBitcoin = true
        if r.status != vsError: allErrored = false
    if sawBitcoin and allErrored:
      backend = newExplorerBackend()
      stderr.writeLine "Local node unreachable; falling back to " & backend.describe() & " ..."
      results = verify(det.timestamp, backend)

  var verified = false
  for r in results:
    case r.status
    of vsBitcoinVerified:
      verified = true
      let t = utc(fromUnix(r.time))
      echo "SUCCESS! Bitcoin block " & $r.height & " attests existence as of " &
        t.format("yyyy-MM-dd'T'HH:mm:ss'Z'") & " UTC"
    of vsPending:
      echo "Pending: " & r.attestation.uri & " (run `ots upgrade`)"
    of vsMismatch:
      echo "FAILED: " & r.message
    of vsError:
      echo "Could not verify (" & r.message & ")"
    of vsUnsupported:
      echo "Skipped: " & r.message
  if not verified:
    quit(2)

proc cmdInfo(args: seq[string]) =
  if args.len == 0: die("info: no .ots file given")
  let det = deserializeDetached(readBytesFile(args[0]))
  echo "File " & det.fileHashOp.name & " hash: " & toHex(det.fileDigest).toLowerAscii
  echo "Timestamp:"
  echo det.timestamp.treeString()

proc cmdCanon(args: seq[string]) =
  var inPath = ""
  var outPath = ""
  var normNumbers = false
  var exclude: seq[string] = @[]
  var i = 0
  while i < args.len:
    case args[i]
    of "-o", "--output": inc i; outPath = args[i]
    of "--normalize-numbers": normNumbers = true
    of "--exclude": inc i; exclude.add args[i]
    else: inPath = args[i]
    inc i
  if inPath.len == 0: die("canon: no file given")
  if not fileExists(inPath): die("no such file: " & inPath)
  let canon =
    try: canonicalizeJson(readFile(inPath), normNumbers, exclude)
    except CanonError as e: die("not valid JSON: " & e.msg); ""
  if outPath.len > 0:
    writeFile(outPath, canon)
    stderr.writeLine "Wrote canonical JSON to " & outPath
  else:
    stdout.write canon

proc main() =
  let params = commandLineParams()
  if params.len == 0 or params[0] in ["-h", "--help", "help"]:
    echo Usage; quit(0)
  let rest = params[1 .. ^1]
  try:
    case params[0]
    of "stamp": cmdStamp(rest)
    of "upgrade": cmdUpgrade(rest)
    of "verify": cmdVerify(rest)
    of "info": cmdInfo(rest)
    of "canon": cmdCanon(rest)
    else: die("unknown command '" & params[0] & "' (try `ots --help`)")
  except DeserializationError as e:
    die("malformed proof: " & e.msg)

when isMainModule:
  main()
