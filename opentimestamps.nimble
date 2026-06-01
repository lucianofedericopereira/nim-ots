# Package

version       = "0.1.0"
author        = "Luciano Federico Pereira"
description   = "OpenTimestamps client and library for Nim"
license       = "LGPL-3.0-or-later"
srcDir        = "src"
installExt    = @["nim"]
bin           = @["ots"]

# Dependencies

requires "nim >= 2.0.0"
requires "nimcrypto >= 0.6.0"

task test, "Run the test suite":
  exec "nim c -r --hints:off tests/test_serialize.nim"
  exec "nim c -r --hints:off tests/test_proof.nim"
  exec "nim c -r --hints:off tests/test_canonical.nim"
