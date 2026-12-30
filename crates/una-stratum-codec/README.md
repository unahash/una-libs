# una-stratum-codec

The `v1` module frames newline-delimited JSON objects. Callers choose a maximum line size, including the newline. `line_prefix` lets synchronous and asynchronous readers keep partial lines across timeouts and consume one message at a time.

The `zec_v2` module encodes and decodes the six-byte little-endian frame header used by UNA's Zcash V2 extension (`0x5a45`). It bounds payloads at 16 KiB and rejects channel-message headers. Authenticate the header before using its payload length.

Both modules are enabled by default. To use one module, set `default-features = false` and enable `v1` or `zec-v2`.
