## OpenTimestamps operations.
##
## An Op transforms a message (byte string) into a new message. Two families:
##   * binary ops  - append/prepend a fixed argument
##   * crypto ops  - a one-way hash (sha1/ripemd160/sha256/keccak256)
##
## Each op has a one-byte tag used in the serialized proof.

import std/[hashes, strutils]
import nimcrypto
import ./serialize

const
  MaxResultLength* = 4096
  MaxMsgLength* = 4096

type
  OpKind* = enum
    opAppend, opPrepend,
    opSHA1, opRIPEMD160, opSHA256, opKECCAK256

  Op* = object
    case kind*: OpKind
    of opAppend, opPrepend:
      arg*: seq[byte]
    else:
      discard

const
  TagAppend = 0xf0'u8
  TagPrepend = 0xf1'u8
  TagSHA1 = 0x02'u8
  TagRIPEMD160 = 0x03'u8
  TagSHA256 = 0x08'u8
  TagKECCAK256 = 0x67'u8

proc tag*(op: Op): byte =
  case op.kind
  of opAppend: TagAppend
  of opPrepend: TagPrepend
  of opSHA1: TagSHA1
  of opRIPEMD160: TagRIPEMD160
  of opSHA256: TagSHA256
  of opKECCAK256: TagKECCAK256

proc isCrypto*(op: Op): bool =
  op.kind in {opSHA1, opRIPEMD160, opSHA256, opKECCAK256}

proc isBinary*(op: Op): bool =
  op.kind in {opAppend, opPrepend}

proc digestLength*(op: Op): int =
  ## Output length of a crypto op (0 for binary ops).
  case op.kind
  of opSHA1, opRIPEMD160: 20
  of opSHA256, opKECCAK256: 32
  else: 0

proc name*(op: Op): string =
  case op.kind
  of opAppend: "append"
  of opPrepend: "prepend"
  of opSHA1: "sha1"
  of opRIPEMD160: "ripemd160"
  of opSHA256: "sha256"
  of opKECCAK256: "keccak256"

proc call*(op: Op, msg: seq[byte]): seq[byte] =
  ## Apply the op to `msg`, producing the next message in the chain.
  case op.kind
  of opAppend:
    result = msg & op.arg
  of opPrepend:
    result = op.arg & msg
  of opSHA1:
    result = @(sha1.digest(msg).data)
  of opRIPEMD160:
    result = @(ripemd160.digest(msg).data)
  of opSHA256:
    result = @(sha256.digest(msg).data)
  of opKECCAK256:
    result = @(keccak256.digest(msg).data)
  if result.len > MaxResultLength:
    raise newException(ValueError, "op result exceeds maximum length")

proc serialize*(op: Op, ctx: var Ser) =
  ctx.writeByte op.tag
  if op.isBinary:
    ctx.writeVarbytes op.arg

proc deserializeFromTag*(ctx: var Deser, tag: byte): Op =
  ## Parse the remainder of an op given its already-read tag byte.
  case tag
  of TagAppend:
    Op(kind: opAppend, arg: ctx.readVarbytes(MaxResultLength, 1))
  of TagPrepend:
    Op(kind: opPrepend, arg: ctx.readVarbytes(MaxResultLength, 1))
  of TagSHA1: Op(kind: opSHA1)
  of TagRIPEMD160: Op(kind: opRIPEMD160)
  of TagSHA256: Op(kind: opSHA256)
  of TagKECCAK256: Op(kind: opKECCAK256)
  else:
    raise newException(DeserializationError, "unknown operation tag 0x" & toHex(tag))

# ---------------------------------------------------------------------------
# value semantics so Op can be a Table key
# ---------------------------------------------------------------------------

proc `==`*(a, b: Op): bool =
  if a.kind != b.kind: return false
  if a.isBinary: return a.arg == b.arg
  true

proc hash*(op: Op): Hash =
  var h: Hash = hash(ord(op.kind))
  if op.isBinary:
    h = h !& hash(op.arg)
  result = !$h

proc `$`*(op: Op): string =
  if op.isBinary:
    op.name & " " & toHex(op.arg)
  else:
    op.name
