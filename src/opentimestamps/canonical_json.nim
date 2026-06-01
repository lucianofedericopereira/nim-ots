## OTS-canonical JSON.
##
## Produces a deterministic byte representation of a JSON document so a
## timestamp survives cosmetic reformatting (whitespace, key order,
## string-escape style, BOM). It normalises:
##   * insignificant whitespace -> removed
##   * object keys              -> sorted by Unicode code point; duplicates rejected
##   * strings                  -> minimal canonical escaping, UTF-8 output
##
## Options:
##   * normalizeNumbers - collapse numerically-equal numbers (1 == 1.0 == 1e0),
##     using string/integer math so precision is never lost. Recommended for
##     pandas/CPython output. It does NOT recover digits a producer already
##     rounded away (e.g. pandas `double_precision`).
##   * exclude - JSON Pointers (RFC 6901) to members removed before hashing, so
##     you can sign a payload while leaving a `meta` section unsigned. A bare
##     name (no leading '/') is shorthand for a top-level key. Excluded paths
##     that are absent are ignored. NOTE: the exclude/normalise options are part
##     of your verification contract — `stamp` and `verify` must use the same.

import std/[algorithm, strutils]

type
  CanonError* = object of CatchableError

  JKind = enum jkObject, jkArray, jkString, jkNumber, jkLiteral
  JNode = ref object
    case kind: JKind
    of jkObject: members: seq[tuple[key: string, val: JNode]]
    of jkArray: items: seq[JNode]
    of jkString: str: string   ## decoded UTF-8
    of jkNumber: num: string   ## source lexeme
    of jkLiteral: lit: string  ## "true" / "false" / "null"

  Parser = object
    s: string
    i: int

proc err(p: Parser, msg: string) {.noreturn.} =
  raise newException(CanonError, msg & " at byte " & $p.i)

proc peek(p: Parser): char =
  if p.i < p.s.len: p.s[p.i] else: '\0'

proc skipWs(p: var Parser) =
  while p.i < p.s.len and p.s[p.i] in {' ', '\t', '\n', '\r'}:
    inc p.i

proc hexVal(c: char): int =
  case c
  of '0'..'9': ord(c) - ord('0')
  of 'a'..'f': ord(c) - ord('a') + 10
  of 'A'..'F': ord(c) - ord('A') + 10
  else: -1

proc encodeUtf8(cp: int, dst: var string) =
  if cp <= 0x7f:
    dst.add char(cp)
  elif cp <= 0x7ff:
    dst.add char(0xc0 or (cp shr 6))
    dst.add char(0x80 or (cp and 0x3f))
  elif cp <= 0xffff:
    dst.add char(0xe0 or (cp shr 12))
    dst.add char(0x80 or ((cp shr 6) and 0x3f))
    dst.add char(0x80 or (cp and 0x3f))
  else:
    dst.add char(0xf0 or (cp shr 18))
    dst.add char(0x80 or ((cp shr 12) and 0x3f))
    dst.add char(0x80 or ((cp shr 6) and 0x3f))
    dst.add char(0x80 or (cp and 0x3f))

proc parseStringRaw(p: var Parser): string =
  ## Consume a JSON string (from its opening quote); return decoded UTF-8 bytes.
  if p.peek != '"': p.err("expected string")
  inc p.i
  result = ""
  while true:
    if p.i >= p.s.len: p.err("unterminated string")
    let c = p.s[p.i]; inc p.i
    if c == '"':
      break
    elif c == '\\':
      if p.i >= p.s.len: p.err("truncated escape")
      let e = p.s[p.i]; inc p.i
      case e
      of '"': result.add '"'
      of '\\': result.add '\\'
      of '/': result.add '/'
      of 'b': result.add '\b'
      of 'f': result.add '\f'
      of 'n': result.add '\n'
      of 'r': result.add '\r'
      of 't': result.add '\t'
      of 'u':
        if p.i + 4 > p.s.len: p.err("truncated \\u escape")
        var cu = 0
        for k in 0 .. 3:
          let h = hexVal(p.s[p.i + k])
          if h < 0: p.err("invalid \\u hex")
          cu = cu * 16 + h
        p.i += 4
        if cu >= 0xd800 and cu <= 0xdbff:
          if p.i + 6 > p.s.len or p.s[p.i] != '\\' or p.s[p.i + 1] != 'u':
            p.err("expected low surrogate")
          p.i += 2
          var lo = 0
          for k in 0 .. 3:
            let h = hexVal(p.s[p.i + k])
            if h < 0: p.err("invalid \\u hex")
            lo = lo * 16 + h
          p.i += 4
          if lo < 0xdc00 or lo > 0xdfff: p.err("invalid low surrogate")
          encodeUtf8(0x10000 + ((cu - 0xd800) shl 10) + (lo - 0xdc00), result)
        elif cu >= 0xdc00 and cu <= 0xdfff:
          p.err("lone low surrogate")
        else:
          encodeUtf8(cu, result)
      else: p.err("invalid escape \\" & e)
    elif c.ord < 0x20:
      p.err("raw control character in string")
    else:
      result.add c

proc encodeString(decoded: string, dst: var string) =
  ## Re-emit a decoded UTF-8 string with canonical (minimal) escaping.
  const hexd = "0123456789abcdef"
  dst.add '"'
  for ch in decoded:
    case ch
    of '"': dst.add "\\\""
    of '\\': dst.add "\\\\"
    of '\b': dst.add "\\b"
    of '\f': dst.add "\\f"
    of '\n': dst.add "\\n"
    of '\r': dst.add "\\r"
    of '\t': dst.add "\\t"
    else:
      let b = ch.ord
      if b < 0x20:
        dst.add "\\u00"
        dst.add hexd[(b shr 4) and 0xf]
        dst.add hexd[b and 0xf]
      else:
        dst.add ch
  dst.add '"'

proc normalizeDecimal(lex: string): string =
  ## Canonical decimal text for a JSON number, via string/integer math (never
  ## through float64, so arbitrary precision survives). Collapses trailing
  ## zeros, exponents and `-0`: 1 == 1.0 == 1e0 -> "1", 1.50 -> "1.5",
  ## 1e3 -> "1000". Extreme exponents are left verbatim to avoid huge output.
  var i = 0
  let neg = i < lex.len and lex[i] == '-'
  if neg: inc i
  var intDigits, fracDigits = ""
  while i < lex.len and lex[i] in {'0'..'9'}: intDigits.add lex[i]; inc i
  if i < lex.len and lex[i] == '.':
    inc i
    while i < lex.len and lex[i] in {'0'..'9'}: fracDigits.add lex[i]; inc i
  var exp = 0
  if i < lex.len and lex[i] in {'e', 'E'}:
    inc i
    let esign = if i < lex.len and lex[i] == '-': -1 else: 1
    if i < lex.len and lex[i] in {'+', '-'}: inc i
    var ed = ""
    while i < lex.len and lex[i] in {'0'..'9'}: ed.add lex[i]; inc i
    if ed.len > 6: return lex
    exp = esign * parseInt(ed)

  var digits = intDigits & fracDigits
  var scale = exp - fracDigits.len
  var lead = 0
  while lead < digits.len - 1 and digits[lead] == '0': inc lead
  digits = digits[lead .. ^1]
  if digits.len == 0 or digits == "0": return "0"
  var t = digits.len
  while t > 1 and digits[t - 1] == '0': dec t; inc scale
  digits = digits[0 ..< t]
  if scale > 100000 or scale < -100000: return lex

  var res =
    if scale >= 0:
      digits & repeat('0', scale)
    elif digits.len > -scale:
      digits[0 ..< digits.len + scale] & "." & digits[digits.len + scale .. ^1]
    else:
      "0." & repeat('0', -scale - digits.len) & digits
  if neg: res = "-" & res
  res

proc parseNumberLex(p: var Parser): string =
  let start = p.i
  if p.peek == '-': inc p.i
  if p.peek == '0':
    inc p.i
  elif p.peek in {'1'..'9'}:
    while p.peek in {'0'..'9'}: inc p.i
  else:
    p.err("invalid number")
  if p.peek == '.':
    inc p.i
    if p.peek notin {'0'..'9'}: p.err("invalid fraction")
    while p.peek in {'0'..'9'}: inc p.i
  if p.peek in {'e', 'E'}:
    inc p.i
    if p.peek in {'+', '-'}: inc p.i
    if p.peek notin {'0'..'9'}: p.err("invalid exponent")
    while p.peek in {'0'..'9'}: inc p.i
  p.s[start ..< p.i]

proc parseValue(p: var Parser): JNode

proc parseObject(p: var Parser): JNode =
  inc p.i # consume '{'
  result = JNode(kind: jkObject)
  p.skipWs()
  if p.peek == '}':
    inc p.i; return
  while true:
    p.skipWs()
    let key = p.parseStringRaw()
    p.skipWs()
    if p.peek != ':': p.err("expected ':'")
    inc p.i
    let val = p.parseValue()
    result.members.add (key, val)
    p.skipWs()
    case p.peek
    of ',': inc p.i
    of '}': inc p.i; break
    else: p.err("expected ',' or '}'")

proc parseArray(p: var Parser): JNode =
  inc p.i # consume '['
  result = JNode(kind: jkArray)
  p.skipWs()
  if p.peek == ']':
    inc p.i; return
  while true:
    result.items.add p.parseValue()
    p.skipWs()
    case p.peek
    of ',': inc p.i
    of ']': inc p.i; break
    else: p.err("expected ',' or ']'")

proc parseValue(p: var Parser): JNode =
  p.skipWs()
  case p.peek
  of '{': p.parseObject()
  of '[': p.parseArray()
  of '"': JNode(kind: jkString, str: p.parseStringRaw())
  of '-', '0'..'9': JNode(kind: jkNumber, num: p.parseNumberLex())
  of 't':
    if p.s.continuesWith("true", p.i): (p.i += 4; JNode(kind: jkLiteral, lit: "true"))
    else: p.err("invalid token")
  of 'f':
    if p.s.continuesWith("false", p.i): (p.i += 5; JNode(kind: jkLiteral, lit: "false"))
    else: p.err("invalid token")
  of 'n':
    if p.s.continuesWith("null", p.i): (p.i += 4; JNode(kind: jkLiteral, lit: "null"))
    else: p.err("invalid token")
  else: p.err("unexpected character")

proc emit(n: JNode, normNumbers: bool, dst: var string) =
  case n.kind
  of jkObject:
    var ms = n.members
    ms.sort(proc(a, b: tuple[key: string, val: JNode]): int = cmp(a.key, b.key))
    for k in 1 ..< ms.len:
      if ms[k].key == ms[k - 1].key:
        raise newException(CanonError, "duplicate object key: " & ms[k].key)
    dst.add '{'
    for idx, m in ms:
      if idx > 0: dst.add ','
      encodeString(m.key, dst)
      dst.add ':'
      emit(m.val, normNumbers, dst)
    dst.add '}'
  of jkArray:
    dst.add '['
    for idx, it in n.items:
      if idx > 0: dst.add ','
      emit(it, normNumbers, dst)
    dst.add ']'
  of jkString: encodeString(n.str, dst)
  of jkNumber: dst.add (if normNumbers: normalizeDecimal(n.num) else: n.num)
  of jkLiteral: dst.add n.lit

# ---------------------------------------------------------------------------
# JSON Pointer (RFC 6901) exclusion
# ---------------------------------------------------------------------------

proc ptrTokens(p: string): seq[string] =
  if p.len == 0: return @[]
  if p[0] != '/': return @[p]  # bare top-level key shorthand
  result = @[]
  for raw in p[1 .. ^1].split('/'):
    result.add raw.replace("~1", "/").replace("~0", "~")

proc asIndex(tok: string): int =
  try: parseInt(tok) except ValueError: -1

proc removeAt(root: JNode, tokens: seq[string]) =
  if tokens.len == 0: return
  var cur = root
  for ti in 0 ..< tokens.len - 1:
    let tok = tokens[ti]
    case cur.kind
    of jkObject:
      var nxt: JNode = nil
      for m in cur.members:
        if m.key == tok: nxt = m.val; break
      if nxt == nil: return
      cur = nxt
    of jkArray:
      let idx = asIndex(tok)
      if idx < 0 or idx >= cur.items.len: return
      cur = cur.items[idx]
    else: return
  let last = tokens[^1]
  case cur.kind
  of jkObject:
    var keep: seq[tuple[key: string, val: JNode]] = @[]
    for m in cur.members:
      if m.key != last: keep.add m
    cur.members = keep
  of jkArray:
    let idx = asIndex(last)
    if idx >= 0 and idx < cur.items.len: cur.items.delete(idx)
  else: discard

# ---------------------------------------------------------------------------

proc canonicalizeJson*(jsonBytes: string, normalizeNumbers = false,
                       exclude: seq[string] = @[]): string =
  ## Return the canonical byte representation of a JSON document.
  ## Raises CanonError if the input is not well-formed JSON.
  var p = Parser(s: jsonBytes, i: 0)
  if p.s.len >= 3 and p.s[0] == '\xEF' and p.s[1] == '\xBB' and p.s[2] == '\xBF':
    p.i = 3 # strip UTF-8 BOM
  let root = p.parseValue()
  p.skipWs()
  if p.i != p.s.len:
    p.err("trailing data after top-level JSON value")
  for pt in exclude:
    removeAt(root, ptrTokens(pt))
  result = ""
  emit(root, normalizeNumbers, result)
