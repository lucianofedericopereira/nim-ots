## OpenTimestamps for Nim — library facade.
##
## Re-exports the building blocks so consumers can `import opentimestamps`:
##   * serialize  - varint / varbytes codec
##   * ops        - operations (append/prepend/sha1/ripemd160/sha256/keccak256)
##   * notary     - time attestations
##   * timestamp  - proof tree + detached .ots container
##   * calendar   - remote calendar HTTP client
##   * bitcoin    - block-header backends (Core RPC / block explorer)
##   * verify     - attestation verification

import opentimestamps/[serialize, ops, notary, timestamp, calendar, bitcoin,
                       verify, canonical_json]
export serialize, ops, notary, timestamp, calendar, bitcoin, verify, canonical_json
