## Time attestations: the "leaves" of a timestamp proof that assert a message
## existed at some time, according to some notary.
##
## Supported:
##   * PendingAttestation            - calendar promises to attest later
##   * BitcoinBlockHeaderAttestation - committed in a Bitcoin block's merkle root
##   * Litecoin / Ethereum variants  - parsed, verification not implemented
##   * UnknownAttestation            - forward-compatible opaque payload

import std/algorithm
import nimcrypto
import ./serialize

const MaxPayloadSize = 8192

type
  AttestationKind* = enum
    atPending, atBitcoin, atLitecoin, atEthereum, atUnknown

  Attestation* = object
    case kind*: AttestationKind
    of atPending:
      uri*: string
    of atBitcoin, atLitecoin, atEthereum:
      height*: uint64
    of atUnknown:
      tag*: array[8, byte]
      payload*: seq[byte]

const
  TagPending*   = [0x83'u8, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e]
  TagBitcoin*   = [0x05'u8, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]
  TagLitecoin*  = [0x06'u8, 0x86, 0x9a, 0x0d, 0x73, 0xd7, 0x1b, 0x45]
  TagEthereum*  = [0x30'u8, 0xfe, 0x80, 0x87, 0xb5, 0xc7, 0xea, 0xd7]
  MaxUriLength  = 1000

proc tagBytes*(a: Attestation): array[8, byte] =
  case a.kind
  of atPending: TagPending
  of atBitcoin: TagBitcoin
  of atLitecoin: TagLitecoin
  of atEthereum: TagEthereum
  of atUnknown: a.tag

proc serializePayload(a: Attestation, ctx: var Ser) =
  case a.kind
  of atPending: ctx.writeVarbytes(toBytes(a.uri))
  of atBitcoin, atLitecoin, atEthereum: ctx.writeVaruint(a.height)
  of atUnknown: ctx.writeBytes(a.payload)

proc serialize*(a: Attestation, ctx: var Ser) =
  ctx.writeBytes(a.tagBytes)
  var pctx = initSer()
  a.serializePayload(pctx)
  ctx.writeVarbytes(pctx.buf)

proc deserializeAttestation*(ctx: var Deser): Attestation =
  let tagSeq = ctx.readBytes(8)
  let payload = ctx.readVarbytes(MaxPayloadSize)
  var tag: array[8, byte]
  for i in 0 .. 7: tag[i] = tagSeq[i]
  var pctx = initDeser(payload)
  if tag == TagPending:
    result = Attestation(kind: atPending, uri: toStr(pctx.readVarbytes(MaxUriLength)))
  elif tag == TagBitcoin:
    result = Attestation(kind: atBitcoin, height: pctx.readVaruint())
  elif tag == TagLitecoin:
    result = Attestation(kind: atLitecoin, height: pctx.readVaruint())
  elif tag == TagEthereum:
    result = Attestation(kind: atEthereum, height: pctx.readVaruint())
  else:
    result = Attestation(kind: atUnknown, tag: tag, payload: payload)

proc `==`*(a, b: Attestation): bool =
  if a.kind != b.kind: return false
  case a.kind
  of atPending: a.uri == b.uri
  of atBitcoin, atLitecoin, atEthereum: a.height == b.height
  of atUnknown: a.tag == b.tag and a.payload == b.payload

proc serializedBytes(a: Attestation): seq[byte] =
  var ctx = initSer()
  a.serialize(ctx)
  ctx.buf

proc cmp*(a, b: Attestation): int =
  ## Canonical ordering used when serializing: by full serialized bytes.
  let sa = a.serializedBytes()
  let sb = b.serializedBytes()
  let n = min(sa.len, sb.len)
  for i in 0 ..< n:
    if sa[i] != sb[i]: return int(sa[i]) - int(sb[i])
  result = sa.len - sb.len

proc sortedCopy*(atts: seq[Attestation]): seq[Attestation] =
  result = atts
  result.sort(cmp)

proc `$`*(a: Attestation): string =
  case a.kind
  of atPending: "PendingAttestation('" & a.uri & "')"
  of atBitcoin: "BitcoinBlockHeaderAttestation(" & $a.height & ")"
  of atLitecoin: "LitecoinBlockHeaderAttestation(" & $a.height & ")"
  of atEthereum: "EthereumBlockHeaderAttestation(" & $a.height & ")"
  of atUnknown: "UnknownAttestation(" & toHex(a.tag) & ")"
