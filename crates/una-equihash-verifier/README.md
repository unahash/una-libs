# una-equihash-verifier

`una-equihash-verifier` checks an Equihash `(200, 9)` proof against a 140-byte Zcash header and computes the SHA-256d share hash. The target comparison takes a big-endian target and interprets the digest as a little-endian integer. Equality satisfies the target.

The caller supplies the finished 140-byte header and 1344-byte packed proof. Every error from the upstream Equihash verifier rejects the proof; detailed error categories are returned for diagnostics.
