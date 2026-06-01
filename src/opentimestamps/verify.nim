## Verify a timestamp's attestations against the blockchain.

import ./timestamp, ./notary, ./bitcoin

type
  VerifyStatus* = enum
    vsBitcoinVerified,   ## confirmed against a Bitcoin block header
    vsPending,           ## calendar attestation; needs `upgrade`
    vsMismatch,          ## attestation present but merkle root disagreed
    vsError,             ## lookup failed (network/node)
    vsUnsupported        ## litecoin/ethereum/unknown — not checked

  VerifyResult* = object
    status*: VerifyStatus
    attestation*: Attestation
    time*: int64         ## block time (unix), when vsBitcoinVerified
    height*: uint64
    message*: string

proc verifyAttestation(msg: seq[byte], a: Attestation, backend: BitcoinBackend): VerifyResult =
  case a.kind
  of atPending:
    VerifyResult(status: vsPending, attestation: a,
                 message: "pending: " & a.uri)
  of atBitcoin:
    try:
      let hdr = backend.getBlockHeader(a.height)
      if msg == hdr.merkleRoot:
        VerifyResult(status: vsBitcoinVerified, attestation: a,
                     time: hdr.time, height: a.height,
                     message: "Bitcoin block " & $a.height)
      else:
        VerifyResult(status: vsMismatch, attestation: a, height: a.height,
                     message: "merkle root mismatch at block " & $a.height)
    except CatchableError as e:
      VerifyResult(status: vsError, attestation: a, height: a.height,
                   message: e.msg)
  of atLitecoin, atEthereum, atUnknown:
    VerifyResult(status: vsUnsupported, attestation: a,
                 message: "unsupported attestation: " & $a)

proc verify*(t: Timestamp, backend: BitcoinBackend): seq[VerifyResult] =
  ## Verify every attestation reachable from `t`.
  result = @[]
  for (msg, a) in t.allAttestations():
    result.add verifyAttestation(msg, a, backend)

proc earliestVerifiedTime*(results: seq[VerifyResult]): int64 =
  ## Smallest block time among Bitcoin-verified attestations, or -1 if none.
  result = -1
  for r in results:
    if r.status == vsBitcoinVerified and (result < 0 or r.time < result):
      result = r.time
