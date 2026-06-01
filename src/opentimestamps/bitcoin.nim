## Bitcoin block-header lookup, used to verify BitcoinBlockHeaderAttestation.
##
## Two backends, mirroring the reference Python client:
##   * Bitcoin Core JSON-RPC (trustless; default, like `ots verify`)
##   * a block explorer REST API (e.g. blockstream.info) as a fallback
##
## A BitcoinBlockHeaderAttestation commits the block's merkle root (in internal
## byte order). Both backends return the merkle root reversed to that order so
## it can be compared directly with the attested message.

import std/[httpclient, strutils, json, os, base64]

type
  BlockHeader* = object
    merkleRoot*: seq[byte]   ## 32 bytes, internal (consensus) byte order
    time*: int64             ## block nTime, seconds since the unix epoch
    height*: uint64

  BitcoinError* = object of CatchableError

  BackendKind* = enum bkCore, bkExplorer
  BitcoinBackend* = object
    case kind*: BackendKind
    of bkCore:
      rpcUrl*: string
      rpcUser*: string
      rpcPassword*: string
    of bkExplorer:
      apiUrl*: string        ## e.g. https://blockstream.info/api

proc reversed(s: seq[byte]): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = s[s.len - 1 - i]

proc parseHexBytes(s: string): seq[byte] =
  doAssert s.len mod 2 == 0
  result = newSeq[byte](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(s[2*i .. 2*i+1]))

# ---------------------------------------------------------------------------
# Bitcoin Core JSON-RPC
# ---------------------------------------------------------------------------

proc cookieAuth(): tuple[user, pass: string] =
  ## Read ~/.bitcoin/.cookie (Core's auto-generated RPC credentials), if present.
  let p = getHomeDir() / ".bitcoin" / ".cookie"
  if fileExists(p):
    let parts = readFile(p).strip().split(':', 1)
    if parts.len == 2:
      return (parts[0], parts[1])
  ("", "")

proc newCoreBackend*(rpcUrl = "http://127.0.0.1:8332", user = "", password = ""): BitcoinBackend =
  var u = user
  var p = password
  if u.len == 0 and p.len == 0:
    (u, p) = cookieAuth()
  BitcoinBackend(kind: bkCore, rpcUrl: rpcUrl, rpcUser: u, rpcPassword: p)

proc rpcCall(b: BitcoinBackend, meth: string, params: JsonNode): JsonNode =
  let client = newHttpClient(timeout = 15000)
  defer: client.close()
  var hdrs = newHttpHeaders({"Content-Type": "application/json"})
  if b.rpcUser.len > 0 or b.rpcPassword.len > 0:
    hdrs["Authorization"] = "Basic " & encode(b.rpcUser & ":" & b.rpcPassword)
  client.headers = hdrs
  let payload = %*{"jsonrpc": "1.0", "id": "ots", "method": meth, "params": params}
  let resp = client.request(b.rpcUrl, httpMethod = HttpPost, body = $payload)
  let body = parseJson(resp.body)
  if body.hasKey("error") and body["error"].kind != JNull:
    raise newException(BitcoinError, "RPC error: " & $body["error"])
  body["result"]

proc coreHeader(b: BitcoinBackend, height: uint64): BlockHeader =
  let blockHash = b.rpcCall("getblockhash", %*[height]).getStr
  let h = b.rpcCall("getblockheader", %*[blockHash, true])
  BlockHeader(
    merkleRoot: reversed(parseHexBytes(h["merkleroot"].getStr)),
    time: h["time"].getBiggestInt,
    height: height)

# ---------------------------------------------------------------------------
# Block explorer (Esplora/blockstream.info-compatible REST)
# ---------------------------------------------------------------------------

proc newExplorerBackend*(apiUrl = "https://blockstream.info/api"): BitcoinBackend =
  var u = apiUrl
  u.removeSuffix("/")
  BitcoinBackend(kind: bkExplorer, apiUrl: u)

proc explorerHeader(b: BitcoinBackend, height: uint64): BlockHeader =
  let client = newHttpClient(timeout = 15000)
  defer: client.close()
  let blockHash = client.getContent(b.apiUrl & "/block-height/" & $height).strip()
  let h = parseJson(client.getContent(b.apiUrl & "/block/" & blockHash))
  BlockHeader(
    merkleRoot: reversed(parseHexBytes(h["merkle_root"].getStr)),
    time: h["timestamp"].getBiggestInt,
    height: height)

# ---------------------------------------------------------------------------

proc getBlockHeader*(b: BitcoinBackend, height: uint64): BlockHeader =
  ## Fetch the block header at `height`, normalising the merkle root to
  ## internal byte order regardless of backend.
  try:
    case b.kind
    of bkCore: coreHeader(b, height)
    of bkExplorer: explorerHeader(b, height)
  except BitcoinError:
    raise
  except CatchableError as e:
    raise newException(BitcoinError, "block lookup failed: " & e.msg)

proc describe*(b: BitcoinBackend): string =
  case b.kind
  of bkCore: "Bitcoin Core RPC (" & b.rpcUrl & ")"
  of bkExplorer: "block explorer (" & b.apiUrl & ")"
