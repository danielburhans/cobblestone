package testkit

import (
	"bytes"
	"compress/zlib"
	"io"
	"testing"
)

func TestCompressibleChunk(t *testing.T) {
	for _, aead := range []AEAD{AES128GCM, AES256GCM, ChaCha20Poly1305} {
		t.Run(aead.Name, func(t *testing.T) {
			v := NewTestVector("compressible_"+aead.Name, aead)
			v.ExpandKey()
			v.Chunk(ChunkSize)
			v.Chunk(ChunkSize)
			v.Chunk(ChunkSize)

			ct := v.Ciphertext()

			var buf bytes.Buffer
			w, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
			w.Write(ct)
			w.Close()

			ratio := float64(buf.Len()) / float64(len(ct))
			t.Logf("original %d bytes, compressed %d bytes (%.1f%%)", len(ct), buf.Len(), ratio*100)
			if ratio > 0.05 {
				t.Errorf("compression ratio %.2f, want < 0.05", ratio)
			}

			// Verify round-trip.
			r, err := zlib.NewReader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			decompressed, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decompressed, ct) {
				t.Fatal("decompressed ciphertext does not match original")
			}
		})
	}
}
