## Timestamp proof tree + the detached-file container.
##
## A Timestamp commits a `msg` to one or more attestations, possibly via a tree
## of operations (each edge is an Op, each node a child Timestamp). The on-wire
## format interleaves op tags, the 0xff "fork" marker, and 0x00 attestation
## markers; see `serializeCtx` / `deserializeCtx`.

import std/[tables, strutils]
import ./serialize, ./ops, ./notary

type
  Timestamp* = ref object
    msg*: seq[byte]
    attestations*: seq[Attestation]
    ops*: OrderedTable[Op, Timestamp]

proc newTimestamp*(msg: seq[byte]): Timestamp =
  Timestamp(msg: msg, attestations: @[], ops: initOrderedTable[Op, Timestamp]())

# ---------------------------------------------------------------------------
# building
# ---------------------------------------------------------------------------

proc add*(t: Timestamp, op: Op): Timestamp =
  ## Add `op` as an edge from `t`, returning (or reusing) the child timestamp.
  if t.ops.hasKey(op):
    return t.ops[op]
  let child = newTimestamp(op.call(t.msg))
  t.ops[op] = child
  child

proc addAttestation*(t: Timestamp, a: Attestation) =
  if a notin t.attestations:
    t.attestations.add a

proc merge*(t: Timestamp, other: Timestamp) =
  ## Union two timestamps committing the same message.
  if t.msg != other.msg:
    raise newException(ValueError, "can't merge timestamps with different messages")
  for a in other.attestations:
    t.addAttestation a
  for op, otherChild in other.ops:
    if t.ops.hasKey(op):
      t.ops[op].merge(otherChild)
    else:
      t.ops[op] = otherChild

# ---------------------------------------------------------------------------
# serialization
# ---------------------------------------------------------------------------

proc serializeCtx*(t: Timestamp, ctx: var Ser) =
  let atts = sortedCopy(t.attestations)

  # All but the last attestation are emitted as 0xff 0x00 <attestation>.
  if atts.len > 1:
    for i in 0 ..< atts.len - 1:
      ctx.writeBytes [0xff'u8, 0x00'u8]
      atts[i].serialize(ctx)

  if t.ops.len == 0:
    ctx.writeByte 0x00'u8
    if atts.len > 0:
      atts[^1].serialize(ctx)
  else:
    if atts.len > 0:
      ctx.writeBytes [0xff'u8, 0x00'u8]
      atts[^1].serialize(ctx)
    var idx = 0
    let n = t.ops.len
    for op, child in t.ops.pairs:
      if idx < n - 1:
        ctx.writeByte 0xff'u8
      op.serialize(ctx)
      child.serializeCtx(ctx)
      inc idx

proc deserializeInto(ctx: var Deser, self: Timestamp)

proc handleTag(ctx: var Deser, self: Timestamp, tg: byte) =
  if tg == 0x00'u8:
    self.attestations.add deserializeAttestation(ctx)
  else:
    let op = deserializeFromTag(ctx, tg)
    let child = newTimestamp(op.call(self.msg))
    deserializeInto(ctx, child)
    self.ops[op] = child

proc deserializeInto(ctx: var Deser, self: Timestamp) =
  ## Read a node: zero or more `0xff`-prefixed steps, then a final step.
  ## A step is either an attestation (tag 0x00) or an operation.
  var tag = ctx.readByte()
  while tag == 0xff'u8:
    handleTag(ctx, self, ctx.readByte())
    tag = ctx.readByte()
  handleTag(ctx, self, tag)

proc deserializeCtx*(ctx: var Deser, initialMsg: seq[byte]): Timestamp =
  result = newTimestamp(initialMsg)
  deserializeInto(ctx, result)

proc deserializeTimestamp*(data: seq[byte], initialMsg: seq[byte]): Timestamp =
  ## Parse a bare (non-detached) timestamp body, as returned by calendars.
  var ctx = initDeser(data)
  deserializeCtx(ctx, initialMsg)

# ---------------------------------------------------------------------------
# traversal
# ---------------------------------------------------------------------------

type AttestationAt* = tuple[msg: seq[byte], att: Attestation]

proc collectAttestations*(t: Timestamp, acc: var seq[AttestationAt]) =
  for a in t.attestations:
    acc.add (t.msg, a)
  for op, child in t.ops:
    child.collectAttestations(acc)

proc allAttestations*(t: Timestamp): seq[AttestationAt] =
  result = @[]
  t.collectAttestations(result)

proc isComplete*(t: Timestamp): bool =
  ## True if at least one non-pending attestation exists somewhere in the tree.
  for (_, a) in t.allAttestations():
    if a.kind != atPending:
      return true
  false

# ---------------------------------------------------------------------------
# pretty printing (matches the shape of `ots info` from the reference client)
# ---------------------------------------------------------------------------

proc dumpInto(t: Timestamp, indent: int, lines: var seq[string]) =
  let pad = repeat("    ", indent)
  for a in sortedCopy(t.attestations):
    lines.add pad & "verify " & $a
  var first = true
  for op, child in t.ops:
    if t.ops.len > 1 and not first:
      lines.add pad & " -> " & $op
    else:
      lines.add pad & $op
    first = false
    child.dumpInto(indent + (if t.ops.len > 1: 1 else: 0), lines)

proc treeString*(t: Timestamp): string =
  var lines: seq[string] = @[]
  t.dumpInto(0, lines)
  lines.join("\n")

# ---------------------------------------------------------------------------
# detached timestamp file (.ots)
# ---------------------------------------------------------------------------

let HeaderMagic* =
  @[byte 0x00] & toBytes("OpenTimestamps") & @[byte 0x00, 0x00] &
  toBytes("Proof") & @[byte 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94]

const
  MajorVersion = 1
  MinFileDigestLength = 20
  MaxFileDigestLength = 64

type
  DetachedTimestampFile* = object
    fileHashOp*: Op       ## crypto op used to hash the original file
    timestamp*: Timestamp ## timestamp whose msg is that file digest

proc fileDigest*(f: DetachedTimestampFile): seq[byte] = f.timestamp.msg

proc newDetachedFromBytes*(fileHashOp: Op, data: openArray[byte]): DetachedTimestampFile =
  ## Hash `data` with `fileHashOp` and wrap it in a fresh detached timestamp.
  doAssert fileHashOp.isCrypto, "file hash op must be a crypto op"
  let digest = fileHashOp.call(@data)
  DetachedTimestampFile(fileHashOp: fileHashOp, timestamp: newTimestamp(digest))

proc serialize*(f: DetachedTimestampFile, ctx: var Ser) =
  ctx.writeBytes HeaderMagic
  ctx.writeVaruint MajorVersion
  f.fileHashOp.serialize(ctx)
  ctx.writeBytes f.timestamp.msg
  f.timestamp.serializeCtx(ctx)

proc serializeBytes*(f: DetachedTimestampFile): seq[byte] =
  var ctx = initSer()
  f.serialize(ctx)
  ctx.buf

proc deserializeDetached*(data: seq[byte]): DetachedTimestampFile =
  var ctx = initDeser(data)
  let magic = ctx.readBytes(HeaderMagic.len)
  if magic != HeaderMagic:
    raise newException(DeserializationError, "not an OpenTimestamps proof (bad magic)")
  let major = ctx.readVaruint()
  if major != MajorVersion:
    raise newException(DeserializationError, "unsupported major version " & $major)
  let op = deserializeFromTag(ctx, ctx.readByte())
  if not op.isCrypto:
    raise newException(DeserializationError, "file hash op must be a crypto op")
  if op.digestLength < MinFileDigestLength or op.digestLength > MaxFileDigestLength:
    raise newException(DeserializationError, "file digest length out of range")
  let digest = ctx.readBytes(op.digestLength)
  result = DetachedTimestampFile(fileHashOp: op, timestamp: deserializeCtx(ctx, digest))
  if not ctx.atEnd:
    raise newException(DeserializationError, "trailing garbage after proof")
