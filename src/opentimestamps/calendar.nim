## Remote calendar HTTP client.
##
## Calendars accept a digest and return a timestamp committing it to a pending
## (and later Bitcoin) attestation. Protocol:
##   POST {url}/digest                 body = raw digest bytes  -> timestamp
##   GET  {url}/timestamp/{hex}        commitment lookup        -> timestamp

import std/[httpclient, strutils]
import nimcrypto
import ./serialize, ./timestamp

const
  UserAgent = "nim-opentimestamps/0.1"
  Accept = "application/vnd.opentimestamps.v1"

type
  CalendarError* = object of CatchableError
  RemoteCalendar* = object
    url*: string

proc newRemoteCalendar*(url: string): RemoteCalendar =
  var u = url
  u.removeSuffix("/")
  RemoteCalendar(url: u)

proc headers(): HttpHeaders =
  newHttpHeaders({
    "User-Agent": UserAgent,
    "Accept": Accept,
    "Content-Type": "application/x-www-form-urlencoded",
  })

proc submit*(cal: RemoteCalendar, digest: seq[byte], timeout = 15000): Timestamp =
  ## Submit a digest; returns a Timestamp committing `digest` (msg = digest).
  let client = newHttpClient(timeout = timeout, headers = headers())
  defer: client.close()
  try:
    let resp = client.request(cal.url & "/digest", httpMethod = HttpPost,
                              body = toStr(digest))
    if resp.code != Http200:
      raise newException(CalendarError,
        cal.url & " returned HTTP " & $resp.code & ": " & resp.body)
    result = deserializeTimestamp(toBytes(resp.body), digest)
  except CalendarError:
    raise
  except CatchableError as e:
    raise newException(CalendarError, cal.url & ": " & e.msg)

proc getTimestamp*(cal: RemoteCalendar, commitment: seq[byte], timeout = 15000): Timestamp =
  ## Look up an upgraded timestamp for a previously-submitted commitment.
  let client = newHttpClient(timeout = timeout, headers = headers())
  defer: client.close()
  let url = cal.url & "/timestamp/" & toHex(commitment).toLowerAscii
  try:
    let resp = client.get(url)
    if resp.code == Http404:
      raise newException(CalendarError, "commitment not found (not yet confirmed)")
    if resp.code != Http200:
      raise newException(CalendarError,
        cal.url & " returned HTTP " & $resp.code & ": " & resp.body)
    result = deserializeTimestamp(toBytes(resp.body), commitment)
  except CalendarError:
    raise
  except CatchableError as e:
    raise newException(CalendarError, cal.url & ": " & e.msg)

const DefaultCalendars* = [
  "https://alice.btc.calendar.opentimestamps.org",
  "https://bob.btc.calendar.opentimestamps.org",
  "https://finney.calendar.eternitywall.com",
  "https://btc.calendar.catallaxy.com",
]
