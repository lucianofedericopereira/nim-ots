import std/unittest
import ../src/opentimestamps/serialize

suite "varuint":
  test "roundtrip":
    for v in [0'u64, 1, 127, 128, 255, 256, 16383, 16384, 0xdeadbeef'u64,
              0xffffffffffffffff'u64]:
      var s = initSer()
      s.writeVaruint v
      var d = initDeser(s.buf)
      check d.readVaruint() == v
      check d.atEnd()

  test "known encodings":
    var s = initSer()
    s.writeVaruint 0
    check s.buf == @[0x00'u8]
    s = initSer()
    s.writeVaruint 128
    check s.buf == @[0x80'u8, 0x01'u8]

suite "varbytes":
  test "roundtrip":
    let payload = @[byte 1, 2, 3, 4, 5]
    var s = initSer()
    s.writeVarbytes payload
    var d = initDeser(s.buf)
    check d.readVarbytes() == payload

  test "length limits":
    var s = initSer()
    s.writeVarbytes @[byte 1, 2, 3]
    var d = initDeser(s.buf)
    expect DeserializationError:
      discard d.readVarbytes(maxLen = 2)

suite "string helpers":
  test "roundtrip":
    check toStr(toBytes("héllo")) == "héllo"
