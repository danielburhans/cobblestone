package chunked_test

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"

	"filippo.io/chunked"
	"filippo.io/chunked/rawchunked"
	"golang.org/x/crypto/chacha20poly1305"
)

type testVector struct {
	Name          string `json:"name"`
	Comment       string `json:"comment"`
	AEAD          string `json:"aead"`
	Expect        string `json:"expect"`
	Key           string `json:"key"`
	AEADKey       string `json:"aead_key"`
	BaseNonce     string `json:"base_nonce"`
	Context       string `json:"context"`
	Ciphertext    []byte `json:"ciphertext"`
	Compressed    bool   `json:"compressed"`
	PayloadSHA256 string `json:"payload_sha256"`
	PayloadLength *int   `json:"payload_length"`
}

type testVectorFile struct {
	Vectors []testVector `json:"vectors"`
}

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf testVectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatal(err)
	}

	for _, vec := range vf.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			if vec.Comment != "" {
				t.Log(vec.Comment)
			}

			key, err := hex.DecodeString(vec.Key)
			if err != nil {
				t.Fatal(err)
			}

			ciphertext := vec.Ciphertext
			if vec.Compressed {
				ciphertext, err = zlibDecompress(ciphertext)
				if err != nil {
					t.Fatal("decompress:", err)
				}
			}

			if vec.AEAD == "AEAD_AES_128_GCM" {
				// Test the high-level chunked package.
				testDecryptReader(t, vec, key, ciphertext)
				testDecryptReaderAt(t, vec, key, ciphertext)
				if vec.Expect == "success" {
					testEncryptWriterRoundTrip(t, vec, key, ciphertext)
					testEncryptReaderRoundTrip(t, vec, key, ciphertext)
				}
			}
			// Test rawchunked for all AEADs. Skip if aead_key is absent
			// (e.g. commitment-only vectors).
			if vec.AEADKey != "" {
				testRawDecryptReader(t, vec, ciphertext)
				testRawDecryptReaderAt(t, vec, ciphertext)
				if vec.Expect == "success" {
					testRawEncryptWriterRoundTrip(t, vec, ciphertext)
					testRawEncryptReaderRoundTrip(t, vec, ciphertext)
				}
			}
		})
	}
}

// newAEAD constructs the cipher.AEAD for the given vector from its aead_key field.
func newAEAD(vec testVector) (cipher.AEAD, error) {
	aeadKey, err := hex.DecodeString(vec.AEADKey)
	if err != nil {
		return nil, err
	}
	switch vec.AEAD {
	case "AEAD_AES_128_GCM", "AEAD_AES_256_GCM":
		block, err := aes.NewCipher(aeadKey)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case "AEAD_CHACHA20_POLY1305":
		return chacha20poly1305.New(aeadKey)
	default:
		return nil, nil
	}
}

const saltSize = 24
const commitmentSize = 32

func testRawDecryptReader(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReader", func(t *testing.T) {
		if len(ciphertext) < saltSize+commitmentSize {
			if vec.Expect == "failure" {
				return
			}
			t.Fatal("ciphertext too short")
		}

		rawPayload := ciphertext[saltSize+commitmentSize:]

		aead, err := newAEAD(vec)
		if err != nil {
			t.Fatal(err)
		}
		if aead == nil {
			t.Skipf("unknown AEAD: %s", vec.AEAD)
		}

		baseNonce, err := hex.DecodeString(vec.BaseNonce)
		if err != nil {
			t.Fatal(err)
		}

		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			if vec.Expect == "failure" && vec.PayloadLength == nil {
				return
			}
			t.Fatal(err)
		}

		var plaintext bytes.Buffer
		_, err = io.Copy(&plaintext, r)
		checkResult(t, vec, plaintext.Bytes(), err)
	})
}

func testRawDecryptReaderAt(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReaderAt", func(t *testing.T) {
		if len(ciphertext) < saltSize+commitmentSize {
			if vec.Expect == "failure" {
				return
			}
			t.Fatal("ciphertext too short")
		}

		rawPayload := ciphertext[saltSize+commitmentSize:]

		aead, err := newAEAD(vec)
		if err != nil {
			t.Fatal(err)
		}
		if aead == nil {
			t.Skipf("unknown AEAD: %s", vec.AEAD)
		}

		baseNonce, err := hex.DecodeString(vec.BaseNonce)
		if err != nil {
			t.Fatal(err)
		}

		ra, err := rawchunked.NewDecryptReaderAt(aead, baseNonce,
			bytes.NewReader(rawPayload), int64(len(rawPayload)))
		if err != nil {
			if vec.Expect == "failure" {
				return
			}
			t.Fatal(err)
		}

		ptSize, err := rawchunked.PlaintextSize(int64(len(rawPayload)))
		if err != nil {
			if vec.Expect == "failure" {
				return
			}
			t.Fatal(err)
		}

		plaintext := make([]byte, ptSize)
		n, err := ra.ReadAt(plaintext, 0)
		if err == io.EOF {
			err = nil
		}
		plaintext = plaintext[:n]
		checkResult(t, vec, plaintext, err)
	})
}

func testDecryptReader(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReader", func(t *testing.T) {
		r, err := chunked.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			if vec.Expect == "failure" && vec.PayloadLength == nil {
				return
			}
			t.Fatalf("NewDecryptReader: %v", err)
		}

		var plaintext bytes.Buffer
		_, err = io.Copy(&plaintext, r)
		checkResult(t, vec, plaintext.Bytes(), err)
	})
}

func testDecryptReaderAt(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReaderAt", func(t *testing.T) {
		ra, err := chunked.NewDecryptReaderAt(key, vec.Context,
			bytes.NewReader(ciphertext), int64(len(ciphertext)))
		if err != nil {
			if vec.Expect == "failure" {
				return
			}
			t.Fatalf("NewDecryptReaderAt: %v", err)
		}

		ptSize, err := chunked.PlaintextSize(int64(len(ciphertext)))
		if err != nil {
			if vec.Expect == "failure" {
				return
			}
			t.Fatalf("PlaintextSize: %v", err)
		}

		plaintext := make([]byte, ptSize)
		n, err := ra.ReadAt(plaintext, 0)
		if err == io.EOF {
			err = nil
		}
		plaintext = plaintext[:n]
		checkResult(t, vec, plaintext, err)
	})
}

func testEncryptWriterRoundTrip(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("EncryptWriter", func(t *testing.T) {
		r, err := chunked.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		var buf bytes.Buffer
		w, err := chunked.NewEncryptWriter(key, vec.Context, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(plaintext); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		r, err = chunked.NewDecryptReader(key, vec.Context, bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Error("EncryptWriter round-trip data mismatch")
		}
	})
}

func testEncryptReaderRoundTrip(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("EncryptReader", func(t *testing.T) {
		r, err := chunked.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		er, err := chunked.NewEncryptReader(key, vec.Context, bytes.NewReader(plaintext))
		if err != nil {
			t.Fatal(err)
		}
		ct, err := io.ReadAll(er)
		if err != nil {
			t.Fatal(err)
		}

		r, err = chunked.NewDecryptReader(key, vec.Context, bytes.NewReader(ct))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Error("EncryptReader round-trip data mismatch")
		}
	})
}

func testRawEncryptWriterRoundTrip(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawEncryptWriter", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]

		aead, err := newAEAD(vec)
		if err != nil {
			t.Fatal(err)
		}
		if aead == nil {
			t.Skipf("unknown AEAD: %s", vec.AEAD)
		}
		baseNonce, err := hex.DecodeString(vec.BaseNonce)
		if err != nil {
			t.Fatal(err)
		}

		// Decrypt the vector to get the plaintext.
		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		// Re-encrypt with EncryptWriter.
		var buf bytes.Buffer
		w, err := rawchunked.NewEncryptWriter(aead, baseNonce, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(plaintext); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		// Decrypt again and compare.
		r, err = rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Error("RawEncryptWriter round-trip data mismatch")
		}
	})
}

func testRawEncryptReaderRoundTrip(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawEncryptReader", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]

		aead, err := newAEAD(vec)
		if err != nil {
			t.Fatal(err)
		}
		if aead == nil {
			t.Skipf("unknown AEAD: %s", vec.AEAD)
		}
		baseNonce, err := hex.DecodeString(vec.BaseNonce)
		if err != nil {
			t.Fatal(err)
		}

		// Decrypt the vector to get the plaintext.
		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		// Re-encrypt with EncryptReader.
		er, err := rawchunked.NewEncryptReader(aead, baseNonce, bytes.NewReader(plaintext))
		if err != nil {
			t.Fatal(err)
		}
		ct, err := io.ReadAll(er)
		if err != nil {
			t.Fatal(err)
		}

		// Decrypt again and compare.
		r, err = rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(ct))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Error("RawEncryptReader round-trip data mismatch")
		}
	})
}

func checkResult(t *testing.T, vec testVector, plaintext []byte, err error) {
	t.Helper()

	switch vec.Expect {
	case "success":
		if err != nil {
			t.Fatalf("expected success, got error: %v", err)
		}
		if vec.PayloadLength == nil {
			t.Fatal("success vector missing payload_length")
		}
		if len(plaintext) != *vec.PayloadLength {
			t.Fatalf("plaintext length %d, want %d", len(plaintext), *vec.PayloadLength)
		}
		checkPayloadHash(t, vec, plaintext)

	case "failure":
		if vec.PayloadLength != nil {
			if len(plaintext) < *vec.PayloadLength {
				t.Fatalf("partial plaintext length %d, want at least %d",
					len(plaintext), *vec.PayloadLength)
			}
			checkPayloadHash(t, vec, plaintext[:*vec.PayloadLength])
		}
		if err == nil {
			t.Fatal("expected failure, got success")
		}
	}
}

func checkPayloadHash(t *testing.T, vec testVector, plaintext []byte) {
	t.Helper()
	if vec.PayloadSHA256 == "" {
		return
	}
	h := sha256.Sum256(plaintext)
	got := hex.EncodeToString(h[:])
	if got != vec.PayloadSHA256 {
		t.Errorf("payload hash mismatch:\n  got  %s\n  want %s", got, vec.PayloadSHA256)
	}
}

func zlibDecompress(data []byte) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}
