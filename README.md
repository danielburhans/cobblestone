# filippo.io/cobblestone

Package `cobblestone` implements the chunked (or streaming) encryption scheme
**Cobblestone-128** or **Cobblestone-256**, as described in
[c2sp.org/chunked-encryption](https://c2sp.org/chunked-encryption).

Cobblestone-128 is based on AES-128-GCM and HKDF-SHA-512, and is designed to
encrypt large messages of up to 4 PiB, allowing authenticated streaming
encryption (provided as an `io.Writer` or `io.Reader`) and decryption (provided
as an `io.Reader`), and authenticated random access (provided as an
`io.ReaderAt`). The message is broken up into 16 KiB chunks, each of which is
encrypted and authenticated separately, with protections against reordering and
truncation attacks.

This scheme has a fixed overhead of 56 bytes and a marginal overhead of
approximately 0.1%.

The `rawchunked` package implements raw mode, where key derivation is left to
the application, and different AEADs can be used.

## Testing

```
go test ./...
go run filippo.io/mostly-harmless/muzoo@latest test --memory 2GiB --timeout 2m
go run honnef.co/go/tools/cmd/staticcheck@latest ./...
```
