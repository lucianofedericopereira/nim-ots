## OTS binary serialization primitives.
##
## Implements the variable-length integer / byte-string encoding used
## throughout the OpenTimestamps proof format, plus tiny reader/writer
## "contexts" mirroring the StreamSerializationContext / BytesSerializationContext
## of the reference Python library.

type
  SerializationError* = object of CatchableError
  DeserializationError* = object of CatchableError

  Ser* = object
    ## Serialization context (writer). Bytes accumulate in `buf`.
    buf*: seq[byte]

  Deser* = object
    ## Deserialization context (reader) over an in-memory buffer.
    data*: seq[byte]
    pos*: int

proc initSer*(): Ser = Ser(buf: @[])

proc initDeser*(data: seq[byte]): Deser = Deser(data: data, pos: 0)

# ---------------------------------------------------------------------------
# string <-> bytes helpers (OTS treats URIs etc. as raw UTF-8 byte strings)
# ---------------------------------------------------------------------------

proc toBytes*(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s:
    result[i] = byte(c)

proc toStr*(bs: openArray[byte]): string =
  result = newString(bs.len)
  for i, b in bs:
    result[i] = char(b)

# ---------------------------------------------------------------------------
# writer
# ---------------------------------------------------------------------------

proc writeByte*(ctx: var Ser, b: byte) =
  ctx.buf.add b

proc writeBytes*(ctx: var Ser, bs: openArray[byte]) =
  ctx.buf.add bs

proc writeVaruint*(ctx: var Ser, value: uint64) =
  ## OTS varuint: 7 data bits per byte, little-endian, high bit = continuation.
  var v = value
  if v == 0:
    ctx.buf.add 0x00'u8
  else:
    while v != 0:
      var b = byte(v and 0x7f)
      if v > 0x7f'u64:
        b = b or 0x80'u8
      ctx.buf.add b
      v = v shr 7

proc writeVarbytes*(ctx: var Ser, bs: openArray[byte]) =
  ctx.writeVaruint(uint64(bs.len))
  ctx.buf.add bs

# ---------------------------------------------------------------------------
# reader
# ---------------------------------------------------------------------------

proc readByte*(ctx: var Deser): byte =
  if ctx.pos >= ctx.data.len:
    raise newException(DeserializationError, "unexpected end of stream")
  result = ctx.data[ctx.pos]
  inc ctx.pos

proc readBytes*(ctx: var Deser, n: int): seq[byte] =
  if n < 0 or ctx.pos + n > ctx.data.len:
    raise newException(DeserializationError, "unexpected end of stream")
  result = ctx.data[ctx.pos ..< ctx.pos + n]
  ctx.pos += n

proc readVaruint*(ctx: var Deser): uint64 =
  var value: uint64 = 0
  var shift = 0
  while true:
    if shift >= 64:
      raise newException(DeserializationError, "varuint too long")
    let b = ctx.readByte()
    value = value or (uint64(b and 0x7f) shl shift)
    if (b and 0x80'u8) == 0:
      break
    shift += 7
  result = value

proc readVarbytes*(ctx: var Deser, maxLen: int = -1, minLen: int = 0): seq[byte] =
  let n = ctx.readVaruint()
  if maxLen >= 0 and n > uint64(maxLen):
    raise newException(DeserializationError, "varbytes longer than maximum")
  if n < uint64(minLen):
    raise newException(DeserializationError, "varbytes shorter than minimum")
  result = ctx.readBytes(int(n))

proc atEnd*(ctx: Deser): bool = ctx.pos >= ctx.data.len
