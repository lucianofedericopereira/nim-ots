## High-level client operations: stamp and upgrade.

import std/[sysrand, tables]
import ./ops, ./notary, ./timestamp, ./calendar

type ClientError* = object of CatchableError

proc stamp*(fileData: openArray[byte],
            calendars = @DefaultCalendars,
            minCalendars = 1): DetachedTimestampFile =
  ## Create a detached timestamp for `fileData`:
  ##   sha256(file) -> append(random 16-byte nonce) -> sha256  == commitment
  ## The commitment (not the file digest) is submitted to each calendar, so the
  ## calendar never learns the file's hash.
  result = newDetachedFromBytes(Op(kind: opSHA256), fileData)

  var nonce = newSeq[byte](16)
  doAssert urandom(nonce), "could not gather randomness for nonce"
  let nonced = result.timestamp.add(Op(kind: opAppend, arg: nonce))
  let commitment = nonced.add(Op(kind: opSHA256))

  var ok = 0
  var errs: seq[string] = @[]
  for url in calendars:
    let cal = newRemoteCalendar(url)
    try:
      commitment.merge(cal.submit(commitment.msg))
      inc ok
    except CatchableError as e:
      errs.add e.msg
  if ok < minCalendars:
    raise newException(ClientError,
      "only " & $ok & "/" & $minCalendars & " calendars responded: " & $errs)

proc collectPending(t: Timestamp, acc: var seq[tuple[node: Timestamp, att: Attestation]]) =
  for a in t.attestations:
    if a.kind == atPending:
      acc.add (t, a)
  for op, child in t.ops:
    collectPending(child, acc)

proc upgrade*(f: var DetachedTimestampFile): tuple[upgraded: int, errors: seq[string]] =
  ## Try to upgrade every pending attestation by querying its calendar.
  ## Returns how many were upgraded and any errors encountered.
  var pending: seq[tuple[node: Timestamp, att: Attestation]] = @[]
  collectPending(f.timestamp, pending)

  var upgraded = 0
  var errors: seq[string] = @[]
  for (node, att) in pending:
    if node.isComplete():
      continue
    let cal = newRemoteCalendar(att.uri)
    try:
      node.merge(cal.getTimestamp(node.msg))
      inc upgraded
    except CatchableError as e:
      errors.add att.uri & ": " & e.msg
  (upgraded, errors)
