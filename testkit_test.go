package cobblestone_test

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"testing/iotest"

	"filippo.io/cobblestone"
	"filippo.io/cobblestone/rawchunked"
)

type testVector struct {
	TcID      int      `json:"tcId"`
	Comment   string   `json:"comment"`
	Key       string   `json:"key"`
	Ctx       string   `json:"ctx"`
	Ct        string   `json:"ct"`
	AEADKey   string   `json:"aeadKey"`
	BaseNonce string   `json:"baseNonce"`
	MsgLength *int     `json:"msgLength"`
	MsgSha512 string   `json:"msgSha512"`
	Result    string   `json:"result"`
	Flags     []string `json:"flags"`

	// AEAD is copied from the test group, and Context is the decoded Ctx.
	AEAD    string `json:"-"`
	Context string `json:"-"`
}

type testVectorFile struct {
	NumberOfTests int `json:"numberOfTests"`
	TestGroups    []struct {
		AEAD  string       `json:"aead"`
		Tests []testVector `json:"tests"`
	} `json:"testGroups"`
}

func TestVectors(t *testing.T) {
	for _, file := range []string{"testdata/vectors_aes_128_gcm.json", "testdata/vectors_aes_256_gcm.json"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var vf testVectorFile
		if err := json.Unmarshal(data, &vf); err != nil {
			t.Fatal(err)
		}

		count := 0
		for _, group := range vf.TestGroups {
			for _, vec := range group.Tests {
				count++
				vec.AEAD = group.AEAD
				runVector(t, vec)
			}
		}
		if count != vf.NumberOfTests {
			t.Errorf("%s: numberOfTests is %d, found %d tests", file, vf.NumberOfTests, count)
		}
	}
}

func runVector(t *testing.T, vec testVector) {
	t.Run(fmt.Sprintf("%s/tc%d", vec.AEAD, vec.TcID), func(t *testing.T) {
		if vec.Comment != "" {
			t.Log(vec.Comment)
		}

		key := fromHex(t, vec.Key)
		vec.Context = string(fromHex(t, vec.Ctx))

		ciphertext, err := zlibDecompress(fromHex(t, vec.Ct))
		if err != nil {
			t.Fatal("decompress:", err)
		}

		if vec.AEAD == "AEAD_AES_128_GCM" || vec.AEAD == "AEAD_AES_256_GCM" {
			// Test the high-level cobblestone package.
			testDecryptReader(t, vec, key, ciphertext)
			testDecryptReaderAt(t, vec, key, ciphertext)
			if vec.Result == "valid" {
				testEncryptWriterRoundTrip(t, vec, key, ciphertext)
				testEncryptReaderRoundTrip(t, vec, key, ciphertext)
				testDecryptReaderAtEOF(t, vec, key, ciphertext)
				testDecryptReaderSrcError(t, vec, key, ciphertext)
				testEncryptReaderSrcError(t, vec, key, ciphertext)
				testDecryptReaderVariants(t, vec, key, ciphertext)
				testEncryptReaderVariants(t, vec, key, ciphertext)
				testDecryptReaderIotest(t, vec, key, ciphertext)
				testDecryptReaderAtIotest(t, vec, key, ciphertext)
			}
		}
		// Test rawchunked for all AEADs. Skip if aeadKey is absent
		// (e.g. commitment-only vectors).
		if vec.AEADKey != "" {
			testRawDecryptReader(t, vec, ciphertext)
			testRawDecryptReaderAt(t, vec, ciphertext)
			if vec.Result == "valid" {
				testRawEncryptWriterRoundTrip(t, vec, ciphertext)
				testRawEncryptReaderRoundTrip(t, vec, ciphertext)
				testRawDecryptReaderAtEOF(t, vec, ciphertext)
				testRawDecryptReaderSrcError(t, vec, ciphertext)
				testRawEncryptReaderSrcError(t, vec, ciphertext)
				testRawDecryptReaderVariants(t, vec, ciphertext)
				testRawEncryptReaderVariants(t, vec, ciphertext)
				testRawDecryptReaderIotest(t, vec, ciphertext)
				testRawDecryptReaderAtIotest(t, vec, ciphertext)
				testRawEncryptReaderIotest(t, vec, ciphertext)
			}
		}

		if vec.Result == "valid" {
			got, err := cobblestone.PlaintextSize(int64(len(ciphertext)))
			if err != nil {
				t.Fatal(err)
			}
			if got != int64(*vec.MsgLength) {
				t.Fatalf("plaintext size: got %d, want %d", got, *vec.MsgLength)
			}

			got, err = rawchunked.PlaintextSize(int64(len(ciphertext) - saltSize - commitmentSize))
			if err != nil {
				t.Fatal(err)
			}
			if got != int64(*vec.MsgLength) {
				t.Fatalf("raw plaintext size: got %d, want %d", got, *vec.MsgLength)
			}
		}
	})
}

// newAEAD constructs the cipher.AEAD for the given vector from its aeadKey field.
func newAEAD(t *testing.T, vec testVector) cipher.AEAD {
	aeadKey := fromHex(t, vec.AEADKey)
	switch vec.AEAD {
	case "AEAD_AES_128_GCM", "AEAD_AES_256_GCM":
		block, err := aes.NewCipher(aeadKey)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		return aead
	default:
		t.Skipf("unknown AEAD: %s", vec.AEAD)
		panic("unreachable")
	}
}

const saltSize = 24
const commitmentSize = 32

func testRawDecryptReader(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReader", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)

		r, err := rawchunked.NewDecryptReader(newAEAD(t, vec), baseNonce, bytes.NewReader(rawPayload))
		if err == io.EOF {
			t.Fatal("NewDecryptReader returned bare io.EOF")
		}
		if err != nil {
			if vec.Result == "invalid" && vec.MsgLength == nil {
				return
			}
			t.Fatal(err)
		}

		var plaintext bytes.Buffer
		_, err = io.Copy(&plaintext, r)
		checkResult(t, vec, plaintext.Bytes(), err)
		checkErrorPersistence(t, vec, r)
	})
}

func testRawDecryptReaderAt(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReaderAt", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)

		ra, err := rawchunked.NewDecryptReaderAt(newAEAD(t, vec), baseNonce,
			bytes.NewReader(rawPayload), int64(len(rawPayload)))
		if err == io.EOF {
			t.Fatal("NewDecryptReaderAt returned bare io.EOF")
		}
		if err != nil {
			if vec.Result == "invalid" {
				return
			}
			t.Fatal(err)
		}

		ptSize, err := rawchunked.PlaintextSize(int64(len(rawPayload)))
		if err != nil {
			if vec.Result == "invalid" {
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

		if vec.Result == "valid" {
			extra := make([]byte, 1)
			if n, err := ra.ReadAt(extra, int64(len(plaintext))); n != 0 || err != io.EOF {
				t.Fatalf("expected EOF after plaintext, got %d extra bytes and error: %v", n, err)
			}
		}
	})
}

func testDecryptReader(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReader", func(t *testing.T) {
		r, err := cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err == io.EOF {
			t.Fatal("NewDecryptReader returned bare io.EOF")
		}
		if err != nil {
			if vec.Result == "invalid" && vec.MsgLength == nil {
				return
			}
			t.Fatalf("NewDecryptReader: %v", err)
		}

		var plaintext bytes.Buffer
		_, err = io.Copy(&plaintext, r)
		checkResult(t, vec, plaintext.Bytes(), err)
		checkErrorPersistence(t, vec, r)
	})
}

func testDecryptReaderAt(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReaderAt", func(t *testing.T) {
		ra, err := cobblestone.NewDecryptReaderAt(key, vec.Context,
			bytes.NewReader(ciphertext), int64(len(ciphertext)))
		if err == io.EOF {
			t.Fatal("NewDecryptReaderAt returned bare io.EOF")
		}
		if err != nil {
			if vec.Result == "invalid" {
				return
			}
			t.Fatalf("NewDecryptReaderAt: %v", err)
		}

		ptSize, err := cobblestone.PlaintextSize(int64(len(ciphertext)))
		if err != nil {
			if vec.Result == "invalid" {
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

		if vec.Result == "valid" {
			extra := make([]byte, 1)
			if n, err := ra.ReadAt(extra, int64(len(plaintext))); n != 0 || err != io.EOF {
				t.Fatalf("expected EOF after plaintext, got %d extra bytes and error: %v", n, err)
			}
		}
	})
}

func testRawDecryptReaderAtEOF(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReaderAtEOF", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)

		src := &eofReaderAt{bytes.NewReader(rawPayload), int64(len(rawPayload))}
		ra, err := rawchunked.NewDecryptReaderAt(newAEAD(t, vec), baseNonce,
			src, int64(len(rawPayload)))
		if err != nil {
			t.Fatal(err)
		}

		ptSize, err := rawchunked.PlaintextSize(int64(len(rawPayload)))
		if err != nil {
			t.Fatal(err)
		}

		// Read a byte to evict the final chunk from the cache, forcing
		// a re-read from src that may return (n, io.EOF).
		if ptSize > 0 {
			ra.ReadAt(make([]byte, 1), 0)
		}

		plaintext := make([]byte, ptSize)
		n, err := ra.ReadAt(plaintext, 0)
		if err == io.EOF {
			err = nil
		}
		if err != nil {
			t.Fatalf("expected success, got error: %v", err)
		}
		if n != int(*vec.MsgLength) {
			t.Fatalf("plaintext length %d, want %d", n, *vec.MsgLength)
		}
		checkPayloadHash(t, vec, plaintext)
	})
}

func testDecryptReaderAtEOF(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReaderAtEOF", func(t *testing.T) {
		src := &eofReaderAt{bytes.NewReader(ciphertext), int64(len(ciphertext))}
		ra, err := cobblestone.NewDecryptReaderAt(key, vec.Context,
			src, int64(len(ciphertext)))
		if err != nil {
			t.Fatal(err)
		}

		ptSize, err := cobblestone.PlaintextSize(int64(len(ciphertext)))
		if err != nil {
			t.Fatal(err)
		}

		// Read a byte to evict the final chunk from the cache, forcing
		// a re-read from src that may return (n, io.EOF).
		if ptSize > 0 {
			ra.ReadAt(make([]byte, 1), 0)
		}

		plaintext := make([]byte, ptSize)
		n, err := ra.ReadAt(plaintext, 0)
		if err == io.EOF {
			err = nil
		}
		if err != nil {
			t.Fatalf("expected success, got error: %v", err)
		}
		if n != int(*vec.MsgLength) {
			t.Fatalf("plaintext length %d, want %d", n, *vec.MsgLength)
		}
		checkPayloadHash(t, vec, plaintext)
	})
}

func testEncryptWriterRoundTrip(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("EncryptWriter", func(t *testing.T) {
		r, err := cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		var buf bytes.Buffer
		w, err := cobblestone.NewEncryptWriter(key, vec.Context, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(plaintext); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err == nil {
			t.Fatal("expected error on second Close, got nil")
		}
		if _, err := w.Write([]byte("x")); err == nil {
			t.Fatal("expected error on Write after Close, got nil")
		}

		r, err = cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(buf.Bytes()))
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
		if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after plaintext, got %d extra bytes and error: %v", n, err)
		}
	})
}

func testEncryptReaderRoundTrip(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("EncryptReader", func(t *testing.T) {
		r, err := cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		er, err := cobblestone.NewEncryptReader(key, vec.Context, bytes.NewReader(plaintext))
		if err != nil {
			t.Fatal(err)
		}
		ct, err := io.ReadAll(er)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := er.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after ciphertext, got %d extra bytes and error: %v", n, err)
		}

		r, err = cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ct))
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
		if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after plaintext, got %d extra bytes and error: %v", n, err)
		}
	})
}

func testRawEncryptWriterRoundTrip(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawEncryptWriter", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)
		aead := newAEAD(t, vec)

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
		if err := w.Close(); err == nil {
			t.Fatal("expected error on second Close, got nil")
		}
		if _, err := w.Write([]byte("x")); err == nil {
			t.Fatal("expected error on Write after Close, got nil")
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
		if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after plaintext, got %d extra bytes and error: %v", n, err)
		}
	})
}

func testRawEncryptReaderRoundTrip(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawEncryptReader", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)
		aead := newAEAD(t, vec)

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
		if n, err := er.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after ciphertext, got %d extra bytes and error: %v", n, err)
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
		if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after plaintext, got %d extra bytes and error: %v", n, err)
		}
	})
}

func testDecryptReaderSrcError(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReaderSrcError", func(t *testing.T) {
		r, err := cobblestone.NewDecryptReader(key, vec.Context,
			&brokenReader{bytes.NewReader(ciphertext)})
		if err != nil {
			t.Fatal(err)
		}
		checkSrcError(t, r)
	})
}

func testRawDecryptReaderSrcError(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReaderSrcError", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)
		r, err := rawchunked.NewDecryptReader(newAEAD(t, vec), baseNonce,
			&brokenReader{bytes.NewReader(rawPayload)})
		if err != nil {
			t.Fatal(err)
		}
		checkSrcError(t, r)
	})
}

func testEncryptReaderSrcError(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("EncryptReaderSrcError", func(t *testing.T) {
		r, err := cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		er, err := cobblestone.NewEncryptReader(key, vec.Context,
			&brokenReader{bytes.NewReader(plaintext)})
		if err != nil {
			t.Fatal(err)
		}
		checkSrcError(t, er)
	})
}

func testRawEncryptReaderSrcError(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawEncryptReaderSrcError", func(t *testing.T) {
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)
		aead := newAEAD(t, vec)

		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		er, err := rawchunked.NewEncryptReader(aead, baseNonce,
			&brokenReader{bytes.NewReader(plaintext)})
		if err != nil {
			t.Fatal(err)
		}
		checkSrcError(t, er)
	})
}

func testDecryptReaderVariants(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	for _, v := range readerVariants {
		t.Run("DecryptReader"+v.name, func(t *testing.T) {
			if v.short && testing.Short() {
				t.Skip()
			}
			r, err := cobblestone.NewDecryptReader(key, vec.Context, v.wrap(bytes.NewReader(ciphertext)))
			if err != nil {
				t.Fatal(err)
			}
			plaintext, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			checkResult(t, vec, plaintext, err)
		})
	}
}

func testRawDecryptReaderVariants(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	for _, v := range readerVariants {
		t.Run("RawDecryptReader"+v.name, func(t *testing.T) {
			if v.short && testing.Short() {
				t.Skip()
			}
			rawPayload := ciphertext[saltSize+commitmentSize:]
			baseNonce := fromHex(t, vec.BaseNonce)
			r, err := rawchunked.NewDecryptReader(newAEAD(t, vec), baseNonce,
				v.wrap(bytes.NewReader(rawPayload)))
			if err != nil {
				t.Fatal(err)
			}
			plaintext, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			checkResult(t, vec, plaintext, err)
		})
	}
}

func testEncryptReaderVariants(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	for _, v := range readerVariants {
		t.Run("EncryptReader"+v.name, func(t *testing.T) {
			if v.short && testing.Short() {
				t.Skip()
			}
			r, err := cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
			if err != nil {
				t.Fatal(err)
			}
			plaintext, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}

			er, err := cobblestone.NewEncryptReader(key, vec.Context, v.wrap(bytes.NewReader(plaintext)))
			if err != nil {
				t.Fatal(err)
			}
			ct, err := io.ReadAll(er)
			if err != nil {
				t.Fatal(err)
			}

			r, err = cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ct))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Error("round-trip data mismatch")
			}
		})
	}
}

func testRawEncryptReaderVariants(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	for _, v := range readerVariants {
		t.Run("RawEncryptReader"+v.name, func(t *testing.T) {
			if v.short && testing.Short() {
				t.Skip()
			}
			rawPayload := ciphertext[saltSize+commitmentSize:]
			baseNonce := fromHex(t, vec.BaseNonce)
			aead := newAEAD(t, vec)

			r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(rawPayload))
			if err != nil {
				t.Fatal(err)
			}
			plaintext, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}

			er, err := rawchunked.NewEncryptReader(aead, baseNonce, v.wrap(bytes.NewReader(plaintext)))
			if err != nil {
				t.Fatal(err)
			}
			ct, err := io.ReadAll(er)
			if err != nil {
				t.Fatal(err)
			}

			r, err = rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(ct))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Error("round-trip data mismatch")
			}
		})
	}
}

func testDecryptReaderIotest(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReaderIotest", func(t *testing.T) {
		if testing.Short() {
			t.Skip()
		}
		r, err := cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		r, err = cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		if err := iotest.TestReader(r, plaintext); err != nil {
			t.Fatal(err)
		}
	})
}

func testDecryptReaderAtIotest(t *testing.T, vec testVector, key, ciphertext []byte) {
	t.Helper()
	t.Run("DecryptReaderAtIotest", func(t *testing.T) {
		if testing.Short() {
			t.Skip()
		}
		r, err := cobblestone.NewDecryptReader(key, vec.Context, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		ra, err := cobblestone.NewDecryptReaderAt(key, vec.Context,
			bytes.NewReader(ciphertext), int64(len(ciphertext)))
		if err != nil {
			t.Fatal(err)
		}
		ptSize, err := cobblestone.PlaintextSize(int64(len(ciphertext)))
		if err != nil {
			t.Fatal(err)
		}
		sr := io.NewSectionReader(ra, 0, ptSize)
		if err := iotest.TestReader(sr, plaintext); err != nil {
			t.Fatal(err)
		}
	})
}

func testRawDecryptReaderIotest(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReaderIotest", func(t *testing.T) {
		if testing.Short() {
			t.Skip()
		}
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)

		r, err := rawchunked.NewDecryptReader(newAEAD(t, vec), baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		r, err = rawchunked.NewDecryptReader(newAEAD(t, vec), baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			t.Fatal(err)
		}
		if err := iotest.TestReader(r, plaintext); err != nil {
			t.Fatal(err)
		}
	})
}

func testRawDecryptReaderAtIotest(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawDecryptReaderAtIotest", func(t *testing.T) {
		if testing.Short() {
			t.Skip()
		}
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)

		r, err := rawchunked.NewDecryptReader(newAEAD(t, vec), baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		ra, err := rawchunked.NewDecryptReaderAt(newAEAD(t, vec), baseNonce,
			bytes.NewReader(rawPayload), int64(len(rawPayload)))
		if err != nil {
			t.Fatal(err)
		}
		ptSize, err := rawchunked.PlaintextSize(int64(len(rawPayload)))
		if err != nil {
			t.Fatal(err)
		}
		sr := io.NewSectionReader(ra, 0, ptSize)
		if err := iotest.TestReader(sr, plaintext); err != nil {
			t.Fatal(err)
		}
	})
}

func testRawEncryptReaderIotest(t *testing.T, vec testVector, ciphertext []byte) {
	t.Helper()
	t.Run("RawEncryptReaderIotest", func(t *testing.T) {
		if testing.Short() {
			t.Skip()
		}
		rawPayload := ciphertext[saltSize+commitmentSize:]
		baseNonce := fromHex(t, vec.BaseNonce)
		aead := newAEAD(t, vec)

		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(rawPayload))
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}

		er, err := rawchunked.NewEncryptReader(aead, baseNonce, bytes.NewReader(plaintext))
		if err != nil {
			t.Fatal(err)
		}
		if err := iotest.TestReader(er, rawPayload); err != nil {
			t.Fatal(err)
		}
	})
}

func checkResult(t *testing.T, vec testVector, plaintext []byte, err error) {
	t.Helper()

	switch vec.Result {
	case "valid":
		if err != nil {
			t.Fatalf("expected success, got error: %v", err)
		}
		if vec.MsgLength == nil {
			t.Fatal("valid vector missing msgLength")
		}
		if len(plaintext) != *vec.MsgLength {
			t.Fatalf("plaintext length %d, want %d", len(plaintext), *vec.MsgLength)
		}
		checkPayloadHash(t, vec, plaintext)

	case "invalid":
		if vec.MsgLength != nil {
			if len(plaintext) < *vec.MsgLength {
				t.Fatalf("partial plaintext length %d, want at least %d",
					len(plaintext), *vec.MsgLength)
			}
			checkPayloadHash(t, vec, plaintext[:*vec.MsgLength])
		}
		if err == nil {
			t.Fatal("expected failure, got success")
		}
	}
}

func checkPayloadHash(t *testing.T, vec testVector, plaintext []byte) {
	t.Helper()
	if vec.MsgSha512 == "" {
		return
	}
	h := sha512.Sum512(plaintext)
	got := hex.EncodeToString(h[:])
	if got != vec.MsgSha512 {
		t.Errorf("payload hash mismatch:\n  got  %s\n  want %s", got, vec.MsgSha512)
	}
}

// brokenReader wraps an io.Reader, replacing io.EOF with errBrokenReader.
// This simulates a source that fails instead of cleanly ending (e.g. a
// truncated HTTP response), testing that readers properly handle and persist
// non-EOF errors from their source.
type brokenReader struct{ r io.Reader }

var errBrokenReader = errors.New("simulated source error")

func (r *brokenReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err == io.EOF {
		return n, errBrokenReader
	}
	return n, err
}

func checkSrcError(t *testing.T, r io.Reader) {
	t.Helper()
	_, err := io.Copy(io.Discard, r)
	if err != errBrokenReader {
		t.Fatalf("expected errBrokenReader, got: %v", err)
	}
	if n, err := r.Read(make([]byte, 1)); n != 0 || err != errBrokenReader {
		t.Fatalf("expected persistent errBrokenReader, got %d bytes and error: %v", n, err)
	}
}

// eofReaderAt wraps an io.ReaderAt, adding io.EOF when the read reaches the
// end of the data. This is valid per the io.ReaderAt contract, which says
// "If the n = len(p) bytes returned by ReadAt are at the end of the input
// source, ReadAt may return either err == EOF or err == nil."
// bytes.Reader never returns (n, io.EOF) when n == len(p), so this wrapper
// exercises the other valid behavior.
type eofReaderAt struct {
	r    io.ReaderAt
	size int64
}

func (r *eofReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.r.ReadAt(p, off)
	if err == nil && off+int64(n) >= r.size {
		err = io.EOF
	}
	return n, err
}

var readerVariants = []struct {
	name  string
	wrap  func(io.Reader) io.Reader
	short bool // skip with testing.Short()
}{
	{"OneByteReader", iotest.OneByteReader, true},
	{"HalfReader", iotest.HalfReader, false},
	{"DataErrReader", iotest.DataErrReader, false},
}

func checkErrorPersistence(t *testing.T, vec testVector, r io.Reader) {
	t.Helper()
	switch vec.Result {
	case "valid":
		if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after plaintext, got %d extra bytes and error: %v", n, err)
		}
	case "invalid":
		if n, err := r.Read(make([]byte, 1)); n != 0 || err == nil || err == io.EOF {
			t.Fatalf("expected persistent error after failure, got %d extra bytes and error: %v", n, err)
		}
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

func fromHex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
