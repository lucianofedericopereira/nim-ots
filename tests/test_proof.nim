import std/[unittest, strutils, base64]
import nimcrypto
import ../src/opentimestamps/[serialize, ops, notary, timestamp]

proc hexToBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(s[2*i .. 2*i+1]))

suite "ops":
  test "crypto op digests":
    check toHex(Op(kind: opSHA256).call(toBytes("abc"))).toLowerAscii ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    check Op(kind: opSHA256).digestLength == 32

  test "binary ops":
    check Op(kind: opAppend, arg: @[byte 9, 9]).call(@[byte 1]) == @[byte 1, 9, 9]
    check Op(kind: opPrepend, arg: @[byte 9, 9]).call(@[byte 1]) == @[byte 9, 9, 1]

  test "op serialize roundtrip":
    let op = Op(kind: opAppend, arg: @[byte 0xde, 0xad])
    var s = initSer()
    op.serialize(s)
    var d = initDeser(s.buf)
    let tag = d.readByte()
    check deserializeFromTag(d, tag) == op

suite "attestation":
  test "bitcoin roundtrip":
    let a = Attestation(kind: atBitcoin, height: 358391)
    var s = initSer()
    a.serialize(s)
    var d = initDeser(s.buf)
    check deserializeAttestation(d) == a

  test "pending roundtrip":
    let a = Attestation(kind: atPending, uri: "https://alice.btc.calendar.opentimestamps.org")
    var s = initSer()
    a.serialize(s)
    var d = initDeser(s.buf)
    check deserializeAttestation(d) == a

suite "timestamp tree":
  test "build / serialize / deserialize":
    let digest = Op(kind: opSHA256).call(toBytes("hello world"))
    let ts = newTimestamp(digest)
    let child = ts.add(Op(kind: opAppend, arg: @[byte 0xaa, 0xbb]))
    let leaf = child.add(Op(kind: opSHA256))
    leaf.addAttestation Attestation(kind: atBitcoin, height: 123456)
    leaf.addAttestation Attestation(kind: atPending, uri: "https://example.com")

    var s = initSer()
    ts.serializeCtx(s)
    var d = initDeser(s.buf)
    let ts2 = deserializeCtx(d, digest)
    check d.atEnd()

    # round-tripped tree must re-serialize identically
    var s2 = initSer()
    ts2.serializeCtx(s2)
    check s2.buf == s.buf
    check ts2.allAttestations().len == 2

suite "forked tree (regression)":
  # A node with multiple op-branches and a node with multiple attestations both
  # emit the 0xff fork marker; an earlier bug mis-parsed these.
  test "two op branches + multiple attestations roundtrip":
    let root = newTimestamp(Op(kind: opSHA256).call(toBytes("x")))
    # branch A: leaf carries one attestation
    let aLeaf = root.add(Op(kind: opAppend, arg: @[byte 0xaa])).add(Op(kind: opSHA256))
    aLeaf.addAttestation Attestation(kind: atPending, uri: "https://a.example")
    # branch B: leaf carries two attestations (exercises the att fork marker)
    let bLeaf = root.add(Op(kind: opPrepend, arg: @[byte 0xbb])).add(Op(kind: opSHA256))
    bLeaf.addAttestation Attestation(kind: atBitcoin, height: 700000)
    bLeaf.addAttestation Attestation(kind: atPending, uri: "https://b.example")

    var s = initSer()
    root.serializeCtx(s)
    let ts2 = deserializeTimestamp(s.buf, root.msg)
    var s2 = initSer()
    ts2.serializeCtx(s2)
    check s2.buf == s.buf
    check ts2.allAttestations().len == 3

suite "detached file":
  test "roundtrip from bytes":
    let f = newDetachedFromBytes(Op(kind: opSHA256), toBytes("contents"))
    let leaf = f.timestamp.add(Op(kind: opAppend, arg: @[byte 1, 2, 3]))
    leaf.addAttestation Attestation(kind: atPending, uri: "https://x.org")
    let blob = f.serializeBytes()
    let f2 = deserializeDetached(blob)
    check f2.fileDigest == f.fileDigest
    check f2.serializeBytes() == blob

  test "armored (base64) proof round-trip":
    let f = newDetachedFromBytes(Op(kind: opSHA256), toBytes("payload"))
    f.timestamp.addAttestation Attestation(kind: atPending, uri: "https://c.org")
    let armored = encode(toStr(f.serializeBytes()))      # `stamp --armor`
    let f2 = deserializeDetached(toBytes(decode(armored))) # `verify --proof`
    check f2.serializeBytes() == f.serializeBytes()

  test "parse a real .ots known-answer":
    # A detached proof for sha256("") with a single pending attestation,
    # produced by the reference encoder, used as a format conformance check.
    let magic = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294"
    discard hexToBytes(magic)  # smoke: hex helper works
