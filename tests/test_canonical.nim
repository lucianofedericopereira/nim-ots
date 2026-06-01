import std/unittest
import ../src/opentimestamps/canonical_json

suite "canonical json":
  test "whitespace and key order are normalised":
    let a = canonicalizeJson("""{ "b": 1, "a": 2 }""")
    let b = canonicalizeJson("{\n  \"a\":2,\n  \"b\":1\n}")
    check a == b
    check a == """{"a":2,"b":1}"""

  test "nested objects sort recursively":
    check canonicalizeJson("""{"z":{"y":1,"x":2},"a":[3,2,1]}""") ==
      """{"a":[3,2,1],"z":{"x":2,"y":1}}"""

  test "arrays preserve order":
    check canonicalizeJson("[3, 1, 2]") == "[3,1,2]"

  test "numbers are preserved verbatim (no float round-trip)":
    # A 64-bit integer beyond 2^53 must survive intact.
    check canonicalizeJson("""{"n": 9007199254740993}""") ==
      """{"n":9007199254740993}"""
    check canonicalizeJson("[1e3, 1.50, -0]") == "[1e3,1.50,-0]"

  test "string escaping is canonicalised":
    # A -> A, tab stays \t, unicode emitted raw
    check canonicalizeJson("\"\\u0041\\t\\u00e9\"") == "\"A\\t\xc3\xa9\""
    check canonicalizeJson("\"\\/\"") == "\"/\""

  test "BOM is stripped":
    check canonicalizeJson("\xEF\xBB\xBF{\"a\":1}") == """{"a":1}"""

  test "the key property: reformatting yields identical bytes":
    let original = """{"amount":42,"tags":["x","y"],"meta":{"v":1}}"""
    let reformatted = """
    {
        "meta": { "v": 1 },
        "tags": [ "x", "y" ],
        "amount": 42
    }
    """
    check canonicalizeJson(original) == canonicalizeJson(reformatted)

  test "rejects duplicate keys":
    expect CanonError:
      discard canonicalizeJson("""{"a":1,"a":2}""")

  test "rejects malformed json":
    expect CanonError:
      discard canonicalizeJson("""{"a":}""")
    expect CanonError:
      discard canonicalizeJson("""{"a":1} trailing""")

suite "numeric normalization (pandas mode)":
  template norm(s: string): string = canonicalizeJson(s, normalizeNumbers = true)

  test "dtype churn: integer vs float forms collapse":
    check norm("[1, 1.0, 1e0, 1.00]") == "[1,1,1,1]"

  test "trailing zeros and exponents":
    check norm("1.50") == "1.5"
    check norm("1e3") == "1000"
    check norm("1.234e2") == "123.4"
    check norm("0.001") == "0.001"
    check norm("-0") == "0"
    check norm("100") == "100"

  test "big integers keep full precision (no float round-trip)":
    check norm("9007199254740993") == "9007199254740993"
    check norm("123456789012345678901234567890") ==
      "123456789012345678901234567890"

  test "negative and fractional":
    check norm("-12.340") == "-12.34"
    check norm("[0.10, 0.20, 0.30]") == "[0.1,0.2,0.3]"

  test "the pandas key property: int<->float reformat verifies equal":
    # column written as ints one run, as floats (after a NaN appeared) the next
    let run1 = """{"qty": 5, "price": 2}"""
    let run2 = """{"price": 2.0, "qty": 5.0}"""
    check norm(run1) == norm(run2)

  test "extreme exponent left verbatim (no blow-up)":
    check norm("1e999999") == "1e999999"

  test "without the flag, numbers stay verbatim":
    check canonicalizeJson("[1, 1.0]") == "[1,1.0]"

suite "exclusion (sign payload, not meta)":
  let doc = """{"meta":{"ots":"xx","gen":"2026-06-01"},"payload":{"qty":5,"id":7}}"""

  test "top-level key excluded (bare name shorthand)":
    check canonicalizeJson(doc, exclude = @["meta"]) ==
      """{"payload":{"id":7,"qty":5}}"""

  test "same via JSON Pointer":
    check canonicalizeJson(doc, exclude = @["/meta"]) ==
      canonicalizeJson(doc, exclude = @["meta"])

  test "the key property: meta can change freely, payload signature holds":
    let v1 = """{"meta":{"gen":"A"},"payload":{"id":7,"qty":5}}"""
    let v2 = """{"payload":{"qty":5,"id":7},"meta":{"gen":"DIFFERENT","extra":1}}"""
    check canonicalizeJson(v1, exclude = @["meta"]) ==
          canonicalizeJson(v2, exclude = @["meta"])

  test "nested pointer excludes just one field":
    check canonicalizeJson(doc, exclude = @["/meta/ots"]) ==
      """{"meta":{"gen":"2026-06-01"},"payload":{"id":7,"qty":5}}"""

  test "absent excluded path is a no-op":
    check canonicalizeJson(doc, exclude = @["/nope"]) == canonicalizeJson(doc)

  test "exclusion composes with number normalization":
    let a = """{"meta":{"x":1},"payload":{"v":1.0}}"""
    let b = """{"payload":{"v":1},"meta":{"x":999}}"""
    check canonicalizeJson(a, normalizeNumbers = true, exclude = @["meta"]) ==
          canonicalizeJson(b, normalizeNumbers = true, exclude = @["meta"])
