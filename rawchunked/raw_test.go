package rawchunked_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"
	"testing/iotest"

	"filippo.io/cobblestone/rawchunked"
)

const cs = rawchunked.ChunkSize

func newAEAD(t *testing.T) (cipher.AEAD, []byte) {
	t.Helper()
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	baseNonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(baseNonce); err != nil {
		t.Fatal(err)
	}
	return aead, baseNonce
}

func TestRoundTrip(t *testing.T) {
	if testing.Short() {
		testRoundTrip(t, 70, cs+1000)
		return
	}

	for _, length := range []int{0, 1000, cs - 1, cs, cs + 1, cs + 100, 2 * cs, 2*cs + 500} {
		for _, stepSize := range []int{512, 600, 1000, cs - 1, cs, cs + 1} {
			t.Run(fmt.Sprintf("len=%d,step=%d", length, stepSize), func(t *testing.T) {
				testRoundTrip(t, stepSize, length)
			})
		}
	}

	length, stepSize := 2*cs+500, 1
	t.Run(fmt.Sprintf("len=%d,step=%d", length, stepSize), func(t *testing.T) {
		testRoundTrip(t, stepSize, length)
	})
}

func testRoundTrip(t *testing.T, stepSize, length int) {
	src := make([]byte, length)
	if _, err := rand.Read(src); err != nil {
		t.Fatal(err)
	}
	aead, baseNonce := newAEAD(t)
	var ciphertext []byte

	t.Run("EncryptWriter", func(t *testing.T) {
		buf := &bytes.Buffer{}
		w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
		if err != nil {
			t.Fatal(err)
		}

		var n int
		for n < length {
			b := min(length-n, stepSize)
			nn, err := w.Write(src[n : n+b])
			if err != nil {
				t.Fatal(err)
			}
			if nn != b {
				t.Errorf("Write returned %d, expected %d", nn, b)
			}
			n += nn

			nn, err = w.Write(src[n:n])
			if err != nil {
				t.Fatal(err)
			}
			if nn != 0 {
				t.Errorf("Write returned %d, expected 0", nn)
			}
		}
		if err := w.Close(); err != nil {
			t.Error("Close returned an error:", err)
		}

		ciphertext = buf.Bytes()
	})

	t.Run("DecryptReader", func(t *testing.T) {
		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}

		var n int
		readBuf := make([]byte, stepSize)
		for n < length {
			nn, err := r.Read(readBuf)
			if err != nil {
				t.Fatalf("Read error at index %d: %v", n, err)
			}

			if !bytes.Equal(readBuf[:nn], src[n:n+nn]) {
				t.Errorf("wrong data at indexes %d - %d", n, n+nn)
			}

			n += nn
		}

		t.Run("TestReader", func(t *testing.T) {
			if length > 1000 && testing.Short() {
				t.Skip("skipping slow iotest.TestReader on long input")
			}
			r, _ := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(ciphertext))
			if err := iotest.TestReader(r, src); err != nil {
				t.Error("iotest.TestReader error on DecryptReader:", err)
			}
		})
	})

	t.Run("DecryptReaderAt", func(t *testing.T) {
		rAt, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(ciphertext), int64(len(ciphertext)))
		if err != nil {
			t.Fatal(err)
		}
		rr := io.NewSectionReader(rAt, 0, int64(len(ciphertext)))

		var n int
		readBuf := make([]byte, stepSize)
		for n < length {
			nn, err := rr.Read(readBuf)
			if n+nn == length && err == io.EOF {
				err = nil
			}
			if err != nil {
				t.Fatalf("ReadAt error at index %d: %v", n, err)
			}

			if !bytes.Equal(readBuf[:nn], src[n:n+nn]) {
				t.Errorf("wrong data at indexes %d - %d", n, n+nn)
			}

			n += nn
		}

		t.Run("TestReader", func(t *testing.T) {
			if length > 1000 && testing.Short() {
				t.Skip("skipping slow iotest.TestReader on long input")
			}
			rr := io.NewSectionReader(rAt, 0, int64(len(src)))
			if err := iotest.TestReader(rr, src); err != nil {
				t.Error("iotest.TestReader error on DecryptReaderAt:", err)
			}
		})
	})

	t.Run("EncryptReader", func(t *testing.T) {
		er, err := rawchunked.NewEncryptReader(aead, baseNonce, bytes.NewReader(src))
		if err != nil {
			t.Fatal(err)
		}

		var n int
		readBuf := make([]byte, stepSize)
		for {
			nn, err := er.Read(readBuf)
			if nn == 0 && err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("EncryptReader Read error at index %d: %v", n, err)
			}

			if !bytes.Equal(readBuf[:nn], ciphertext[n:n+nn]) {
				t.Errorf("EncryptReader wrong data at indexes %d - %d", n, n+nn)
			}

			n += nn
		}
		if n != len(ciphertext) {
			t.Errorf("EncryptReader read %d bytes, expected %d", n, len(ciphertext))
		}

		t.Run("TestReader", func(t *testing.T) {
			if length > 1000 && testing.Short() {
				t.Skip("skipping slow iotest.TestReader on long input")
			}
			er, _ := rawchunked.NewEncryptReader(aead, baseNonce, bytes.NewReader(src))
			if err := iotest.TestReader(er, ciphertext); err != nil {
				t.Error("iotest.TestReader error on EncryptReader:", err)
			}
		})
	})
}

// trackingReaderAt wraps an io.ReaderAt and tracks whether ReadAt was called.
type trackingReaderAt struct {
	r      io.ReaderAt
	called bool
}

func (t *trackingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	t.called = true
	return t.r.ReadAt(p, off)
}

func (t *trackingReaderAt) reset() {
	t.called = false
}

func TestDecryptReaderAt(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	// Create plaintext spanning exactly 3 chunks: 2 full chunks + partial third
	plaintextSize := 2*cs + 500
	plaintext := make([]byte, plaintextSize)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	// Encrypt
	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	// Create tracking ReaderAt
	tracker := &trackingReaderAt{r: bytes.NewReader(ciphertext)}

	// Create DecryptReaderAt (this reads and caches the final chunk)
	ra, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, tracker, int64(len(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	tracker.reset()

	// Helper to check reads
	checkRead := func(name string, off int64, size int, wantN int, wantEOF bool, wantSrcRead bool) {
		t.Helper()
		tracker.reset()
		p := make([]byte, size)
		n, err := ra.ReadAt(p, off)

		if wantEOF {
			if err != io.EOF {
				t.Errorf("%s: got err=%v, want EOF", name, err)
			}
		} else {
			if err != nil {
				t.Errorf("%s: got err=%v, want nil", name, err)
			}
		}

		if n != wantN {
			t.Errorf("%s: got n=%d, want %d", name, n, wantN)
		}

		if tracker.called != wantSrcRead {
			t.Errorf("%s: src.ReadAt called=%v, want %v", name, tracker.called, wantSrcRead)
		}

		// Verify data correctness
		if n > 0 && off >= 0 && off < int64(plaintextSize) {
			end := int(off) + n
			if end > plaintextSize {
				end = plaintextSize
			}
			if !bytes.Equal(p[:n], plaintext[off:end]) {
				t.Errorf("%s: data mismatch", name)
			}
		}
	}

	// Test 1: Read from final chunk (cached by constructor)
	checkRead("final chunk (cached)", int64(2*cs+100), 100, 100, false, false)

	// Test 2: Read spanning second and third chunk
	checkRead("span chunks 1-2", int64(cs+cs-50), 100, 100, false, true)

	// Test 3: Read from final chunk again (cached from test 2)
	checkRead("final chunk after span", int64(2*cs+200), 100, 100, false, false)

	// Test 4: Read from final chunk again (now cached)
	checkRead("final chunk (cached again)", int64(2*cs+50), 50, 50, false, false)

	// Test 5: Read from first chunk (not cached)
	checkRead("first chunk", 0, 100, 100, false, true)

	// Test 6: Read from first chunk again (now cached)
	checkRead("first chunk (cached)", 50, 100, 100, false, false)

	// Test 7: Read spanning all chunks
	tracker.reset()
	p := make([]byte, plaintextSize)
	n, err := ra.ReadAt(p, 0)
	if err != io.EOF {
		t.Errorf("span all: got err=%v, want EOF", err)
	}
	if n != plaintextSize {
		t.Errorf("span all: got n=%d, want %d", n, plaintextSize)
	}
	if !bytes.Equal(p, plaintext) {
		t.Errorf("span all: data mismatch")
	}

	// Test 8: Read beyond the end (offset > size)
	tracker.reset()
	p = make([]byte, 100)
	n, err = ra.ReadAt(p, int64(plaintextSize+100))
	if err == nil {
		t.Error("beyond end: expected error, got nil")
	}
	if n != 0 {
		t.Errorf("beyond end: got n=%d, want 0", n)
	}

	// Test 9: Read with off = size (should return 0, EOF)
	tracker.reset()
	p = make([]byte, 100)
	n, err = ra.ReadAt(p, int64(plaintextSize))
	if err != io.EOF {
		t.Errorf("off=size: got err=%v, want EOF", err)
	}
	if n != 0 {
		t.Errorf("off=size: got n=%d, want 0", n)
	}

	// Test 10: Read spanning last chunk and beyond
	tracker.reset()
	p = make([]byte, 1000) // request more than available
	n, err = ra.ReadAt(p, int64(2*cs+400))
	if err != io.EOF {
		t.Errorf("span last+beyond: got err=%v, want EOF", err)
	}
	wantN := 500 - 400 // only 100 bytes available from offset 2*cs+400
	if n != wantN {
		t.Errorf("span last+beyond: got n=%d, want %d", n, wantN)
	}
	if !bytes.Equal(p[:n], plaintext[2*cs+400:]) {
		t.Error("span last+beyond: data mismatch")
	}

	// Test 11: Read spanning second+last chunk and beyond
	tracker.reset()
	p = make([]byte, cs+1000) // request more than available
	n, err = ra.ReadAt(p, int64(cs+100))
	if err != io.EOF {
		t.Errorf("span 1-2+beyond: got err=%v, want EOF", err)
	}
	wantN = plaintextSize - (cs + 100)
	if n != wantN {
		t.Errorf("span 1-2+beyond: got n=%d, want %d", n, wantN)
	}
	if !bytes.Equal(p[:n], plaintext[cs+100:]) {
		t.Error("span 1-2+beyond: data mismatch")
	}

	// Test 12: Negative offset
	tracker.reset()
	p = make([]byte, 100)
	n, err = ra.ReadAt(p, -1)
	if err == nil {
		t.Error("negative offset: expected error, got nil")
	}
	if n != 0 {
		t.Errorf("negative offset: got n=%d, want 0", n)
	}

	// Test 13: Zero-length read in the middle
	tracker.reset()
	p = make([]byte, 0)
	n, err = ra.ReadAt(p, 100)
	if err != nil {
		t.Errorf("zero-length middle: got err=%v, want nil", err)
	}
	if n != 0 {
		t.Errorf("zero-length middle: got n=%d, want 0", n)
	}

	// Test 14: Zero-length read at end
	tracker.reset()
	p = make([]byte, 0)
	n, err = ra.ReadAt(p, int64(plaintextSize))
	if err != nil {
		t.Errorf("zero-length end: got err=%v, want nil", err)
	}
	if n != 0 {
		t.Errorf("zero-length end: got n=%d, want 0", n)
	}

	// Test 15: Read exactly one chunk at chunk boundary
	checkRead("exact chunk at boundary", int64(cs), cs, cs, false, true)

	// Test 16: Read one byte at each chunk boundary
	checkRead("one byte at start", 0, 1, 1, false, true)
	checkRead("one byte at cs-1", int64(cs-1), 1, 1, false, false) // cached from test 15
	checkRead("one byte at cs", int64(cs), 1, 1, false, true)
	checkRead("one byte at 2*cs-1", int64(2*cs-1), 1, 1, false, false) // same chunk
	checkRead("one byte at 2*cs", int64(2*cs), 1, 1, false, true)
	checkRead("last byte", int64(plaintextSize-1), 1, 1, true, false) // same chunk, EOF because we reach end

	// Test 17: Read crossing exactly one chunk boundary
	checkRead("cross boundary 0-1", int64(cs-50), 100, 100, false, true)
	checkRead("cross boundary 1-2", int64(2*cs-50), 100, 100, false, true)
}

func TestDecryptReaderAtEmpty(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	// Create empty encrypted file
	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	tracker := &trackingReaderAt{r: bytes.NewReader(ciphertext)}
	ra, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, tracker, int64(len(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	tracker.reset()

	// Test 1: Read from empty file at offset 0
	p := make([]byte, 100)
	n, err := ra.ReadAt(p, 0)
	if err != io.EOF {
		t.Errorf("empty read: got err=%v, want EOF", err)
	}
	if n != 0 {
		t.Errorf("empty read: got n=%d, want 0", n)
	}

	// Test 2: Zero-length read from empty file
	p = make([]byte, 0)
	n, err = ra.ReadAt(p, 0)
	if err != nil {
		t.Errorf("empty zero-length: got err=%v, want nil", err)
	}
	if n != 0 {
		t.Errorf("empty zero-length: got n=%d, want 0", n)
	}

	// Test 3: Read beyond empty file
	p = make([]byte, 100)
	n, err = ra.ReadAt(p, 1)
	if err == nil {
		t.Error("empty beyond: expected error, got nil")
	}
	if n != 0 {
		t.Errorf("empty beyond: got n=%d, want 0", n)
	}
}

func TestDecryptReaderAtSingleChunk(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	// Single chunk, not full
	plaintext := make([]byte, 1000)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	tracker := &trackingReaderAt{r: bytes.NewReader(ciphertext)}
	ra, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, tracker, int64(len(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	tracker.reset()

	// All reads should use cache (final chunk = only chunk)
	p := make([]byte, 100)
	n, err := ra.ReadAt(p, 0)
	if err != nil {
		t.Errorf("single chunk start: got err=%v, want nil", err)
	}
	if n != 100 {
		t.Errorf("single chunk start: got n=%d, want 100", n)
	}
	if tracker.called {
		t.Error("single chunk start: unexpected src.ReadAt call")
	}
	if !bytes.Equal(p[:n], plaintext[:100]) {
		t.Error("single chunk start: data mismatch")
	}

	// Read at end
	n, err = ra.ReadAt(p, 900)
	if err != io.EOF {
		t.Errorf("single chunk end: got err=%v, want EOF", err)
	}
	if n != 100 {
		t.Errorf("single chunk end: got n=%d, want 100", n)
	}
	if tracker.called {
		t.Error("single chunk end: unexpected src.ReadAt call")
	}
	if !bytes.Equal(p[:n], plaintext[900:]) {
		t.Error("single chunk end: data mismatch")
	}
}

func TestDecryptReaderAtFullChunks(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	// Exactly 2 full chunks
	plaintext := make([]byte, 2*cs)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	tracker := &trackingReaderAt{r: bytes.NewReader(ciphertext)}
	ra, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, tracker, int64(len(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	tracker.reset()

	// Read last byte of second chunk (cached final empty chunk won't help here)
	p := make([]byte, 1)
	n, err := ra.ReadAt(p, int64(2*cs-1))
	if err != io.EOF {
		t.Errorf("last byte: got err=%v, want EOF", err)
	}
	if n != 1 {
		t.Errorf("last byte: got n=%d, want 1", n)
	}
	if p[0] != plaintext[2*cs-1] {
		t.Error("last byte: data mismatch")
	}

	// Read at exactly the boundary between chunks
	p = make([]byte, 100)
	n, err = ra.ReadAt(p, int64(cs-50))
	if err != nil {
		t.Errorf("boundary: got err=%v, want nil", err)
	}
	if n != 100 {
		t.Errorf("boundary: got n=%d, want 100", n)
	}
	if !bytes.Equal(p, plaintext[cs-50:cs+50]) {
		t.Error("boundary: data mismatch")
	}
}

func TestDecryptReaderAtWrongKey(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	plaintext := make([]byte, 1000)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	// Try to decrypt with wrong key
	wrongAead, _ := newAEAD(t)

	_, err = rawchunked.NewDecryptReaderAt(wrongAead, baseNonce, bytes.NewReader(ciphertext), int64(len(ciphertext)))
	if err == nil {
		t.Error("wrong key: expected error, got nil")
	}
}

func TestDecryptReaderAtInvalidSize(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	plaintext := make([]byte, 1000)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	// Wrong size (too small)
	_, err = rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(ciphertext), int64(len(ciphertext)-1))
	if err == nil {
		t.Error("wrong size (small): expected error, got nil")
	}

	// Wrong size (too large)
	_, err = rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(ciphertext), int64(len(ciphertext)+1))
	if err == nil {
		t.Error("wrong size (large): expected error, got nil")
	}

	// Negative sizes and sizes that would overflow the chunk count computation
	// must be rejected with an error rather than a panic.
	encChunkSize := int64(cs + rawchunked.ChunkOverhead)
	for _, size := range []int64{-1, -70000, math.MaxInt64, math.MaxInt64 - 200, math.MaxInt64 - encChunkSize + 2} {
		if _, err := rawchunked.EncryptedChunkCount(size); err == nil {
			t.Errorf("EncryptedChunkCount(%d): expected error, got nil", size)
		}
		if _, err := rawchunked.PlaintextSize(size); err == nil {
			t.Errorf("PlaintextSize(%d): expected error, got nil", size)
		}
		if _, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(ciphertext), size); err == nil {
			t.Errorf("NewDecryptReaderAt(%d): expected error, got nil", size)
		}
	}
}

func TestDecryptReaderAtTruncated(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	plaintext := make([]byte, 2*cs+500)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	// Truncate ciphertext but lie about size
	truncated := ciphertext[:len(ciphertext)-100]
	_, err = rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(truncated), int64(len(ciphertext)))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated: got err=%v, want io.ErrUnexpectedEOF", err)
	}
}

func TestDecryptReaderAtTruncatedChunk(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	// Create 4 chunks: 3 full + 1 partial
	plaintext := make([]byte, 3*cs+500)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	// Truncate to 3 chunks (remove the actual final chunk).
	// This is a full-sized final chunk, which is invalid per the spec.
	encChunkSize := cs + rawchunked.ChunkOverhead
	truncatedSize := int64(3 * encChunkSize)
	truncated := ciphertext[:truncatedSize]

	_, err = rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(truncated), truncatedSize)
	if err == nil {
		t.Error("truncated at chunk boundary: expected error, got nil")
	}
}

func TestDecryptReaderAtConcurrent(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	// Create plaintext spanning 3 chunks: 2 full + partial
	plaintextSize := 2*cs + 500
	plaintext := make([]byte, plaintextSize)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	// Encrypt
	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	ra, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(ciphertext), int64(len(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("same chunk", func(t *testing.T) {
		t.Parallel()
		const goroutines = 10
		const iterations = 100
		errc := make(chan error, goroutines)

		for g := range goroutines {
			go func(id int) {
				for i := range iterations {
					off := int64((id*iterations + i) % 500)
					p := make([]byte, 100)
					n, err := ra.ReadAt(p, off)
					if err != nil {
						errc <- fmt.Errorf("goroutine %d iter %d: %v", id, i, err)
						return
					}
					if n != 100 {
						errc <- fmt.Errorf("goroutine %d iter %d: n=%d, want 100", id, i, n)
						return
					}
					if !bytes.Equal(p, plaintext[off:off+100]) {
						errc <- fmt.Errorf("goroutine %d iter %d: data mismatch", id, i)
						return
					}
				}
				errc <- nil
			}(g)
		}

		for range goroutines {
			if err := <-errc; err != nil {
				t.Error(err)
			}
		}
	})

	t.Run("different chunks", func(t *testing.T) {
		t.Parallel()
		const goroutines = 10
		const iterations = 100
		errc := make(chan error, goroutines)

		for g := range goroutines {
			go func(id int) {
				for i := range iterations {
					// Each goroutine reads from a different chunk based on id
					chunkIdx := id % 3
					off := int64(chunkIdx*cs + (i % 400))
					size := 100
					if off+int64(size) > int64(plaintextSize) {
						size = plaintextSize - int(off)
					}
					p := make([]byte, size)
					n, err := ra.ReadAt(p, off)
					if n == size && err == io.EOF {
						err = nil // EOF at end is acceptable
					}
					if err != nil {
						errc <- fmt.Errorf("goroutine %d iter %d: off=%d: %v", id, i, off, err)
						return
					}
					if n != size {
						errc <- fmt.Errorf("goroutine %d iter %d: n=%d, want %d", id, i, n, size)
						return
					}
					if !bytes.Equal(p[:n], plaintext[off:off+int64(n)]) {
						errc <- fmt.Errorf("goroutine %d iter %d: data mismatch", id, i)
						return
					}
				}
				errc <- nil
			}(g)
		}

		for range goroutines {
			if err := <-errc; err != nil {
				t.Error(err)
			}
		}
	})

	t.Run("across chunks", func(t *testing.T) {
		t.Parallel()
		const goroutines = 10
		const iterations = 100
		errc := make(chan error, goroutines)

		for g := range goroutines {
			go func(id int) {
				for i := range iterations {
					// Read across chunk boundaries
					boundary := (id%2 + 1) * cs // either cs or 2*cs
					off := int64(boundary - 50 + (i % 30))
					size := 100
					if off+int64(size) > int64(plaintextSize) {
						size = plaintextSize - int(off)
					}
					if size <= 0 {
						continue
					}
					p := make([]byte, size)
					n, err := ra.ReadAt(p, off)
					if n == size && err == io.EOF {
						err = nil
					}
					if err != nil {
						errc <- fmt.Errorf("goroutine %d iter %d: off=%d size=%d: %v", id, i, off, size, err)
						return
					}
					if n != size {
						errc <- fmt.Errorf("goroutine %d iter %d: n=%d, want %d", id, i, n, size)
						return
					}
					if !bytes.Equal(p[:n], plaintext[off:off+int64(n)]) {
						errc <- fmt.Errorf("goroutine %d iter %d: data mismatch", id, i)
						return
					}
				}
				errc <- nil
			}(g)
		}

		for range goroutines {
			if err := <-errc; err != nil {
				t.Error(err)
			}
		}
	})
}

func TestShortFinalChunk(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	// Encrypt a message that produces a full final chunk (exactly cs bytes),
	// which requires an empty trailing chunk.
	plaintext := make([]byte, cs)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	// Verify the ciphertext has two encrypted chunks (one full + one empty).
	encChunkSize := cs + rawchunked.ChunkOverhead
	if len(ciphertext) != encChunkSize+rawchunked.ChunkOverhead {
		t.Fatalf("expected ciphertext length %d, got %d",
			encChunkSize+rawchunked.ChunkOverhead, len(ciphertext))
	}

	t.Run("valid", func(t *testing.T) {
		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(ciphertext))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Error("data mismatch")
		}
	})

	t.Run("truncated to full final chunk", func(t *testing.T) {
		// Remove the empty final chunk, leaving only one full encrypted chunk.
		// DecryptReader should detect this as truncation.
		truncated := ciphertext[:encChunkSize]
		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(truncated))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(r)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("truncated message with full final chunk: got err=%v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("empty input", func(t *testing.T) {
		// An empty input is truncated, too.
		r, err := rawchunked.NewDecryptReader(aead, baseNonce, bytes.NewReader(nil))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(r)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("empty input: got err=%v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("EncryptedChunkCount rejects full final chunk", func(t *testing.T) {
		// A size that is an exact multiple of encChunkSize means the final
		// chunk is full, which is invalid.
		_, err := rawchunked.EncryptedChunkCount(int64(encChunkSize))
		if err == nil {
			t.Error("expected error for size with full final chunk")
		}
		_, err = rawchunked.EncryptedChunkCount(int64(2 * encChunkSize))
		if err == nil {
			t.Error("expected error for size with full final chunk (2 chunks)")
		}
	})

	t.Run("DecryptReaderAt rejects full final chunk", func(t *testing.T) {
		_, err := rawchunked.NewDecryptReaderAt(aead, baseNonce,
			bytes.NewReader(ciphertext[:encChunkSize]), int64(encChunkSize))
		if err == nil {
			t.Error("expected error for size with full final chunk")
		}
	})
}

func TestMaxChunks(t *testing.T) {
	const maxChunks = 1 << 38
	encChunkSize := int64(cs + rawchunked.ChunkOverhead)

	t.Run("EncryptedChunkCount at limit", func(t *testing.T) {
		// Exactly 2^38 chunks: (2^38 - 1) full chunks + 1 empty final chunk.
		validSize := (maxChunks-1)*encChunkSize + int64(rawchunked.ChunkOverhead)
		chunks, err := rawchunked.EncryptedChunkCount(validSize)
		if err != nil {
			t.Fatalf("expected no error for 2^38 chunks, got: %v", err)
		}
		if chunks != maxChunks {
			t.Fatalf("expected %d chunks, got %d", maxChunks, chunks)
		}
	})

	t.Run("EncryptedChunkCount over limit", func(t *testing.T) {
		// 2^38 + 1 chunks: 2^38 full chunks + 1 empty final chunk.
		overSize := maxChunks*encChunkSize + int64(rawchunked.ChunkOverhead)
		_, err := rawchunked.EncryptedChunkCount(overSize)
		if err == nil {
			t.Error("expected error for 2^38 + 1 chunks")
		}
	})

	t.Run("PlaintextSize at limit", func(t *testing.T) {
		validSize := (maxChunks-1)*encChunkSize + int64(rawchunked.ChunkOverhead)
		ptSize, err := rawchunked.PlaintextSize(validSize)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		// Plaintext is (2^38 - 1) full chunks, last chunk is empty.
		expectedPt := (maxChunks - 1) * int64(cs)
		if ptSize != expectedPt {
			t.Fatalf("expected plaintext size %d, got %d", expectedPt, ptSize)
		}
	})

	t.Run("NewDecryptReaderAt rejects over limit", func(t *testing.T) {
		aead, baseNonce := newAEAD(t)
		overSize := maxChunks*encChunkSize + int64(rawchunked.ChunkOverhead)
		_, err := rawchunked.NewDecryptReaderAt(aead, baseNonce,
			bytes.NewReader(nil), overSize)
		if err == nil {
			t.Error("expected error for oversized message")
		}
	})
}

func TestDecryptReaderAtCorrupted(t *testing.T) {
	aead, baseNonce := newAEAD(t)

	plaintext := make([]byte, 2*cs+500)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := rawchunked.NewEncryptWriter(aead, baseNonce, buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := bytes.Clone(buf.Bytes())

	// Corrupt final chunk - should fail in constructor
	corruptedFinal := bytes.Clone(ciphertext)
	corruptedFinal[len(corruptedFinal)-10] ^= 0xFF
	_, err = rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(corruptedFinal), int64(len(corruptedFinal)))
	if err == nil {
		t.Error("corrupted final: expected error, got nil")
	}

	// Corrupt first chunk - should fail on read
	corruptedFirst := bytes.Clone(ciphertext)
	corruptedFirst[10] ^= 0xFF
	ra, err := rawchunked.NewDecryptReaderAt(aead, baseNonce, bytes.NewReader(corruptedFirst), int64(len(corruptedFirst)))
	if err != nil {
		t.Fatalf("corrupted first constructor: unexpected error: %v", err)
	}
	p := make([]byte, 100)
	_, err = ra.ReadAt(p, 0)
	if err == nil {
		t.Error("corrupted first read: expected error, got nil")
	}
}

// fakeAEAD is a cipher.AEAD with configurable overhead and nonce size.
type fakeAEAD struct {
	overhead, nonceSize int
}

func (f fakeAEAD) NonceSize() int                               { return f.nonceSize }
func (f fakeAEAD) Overhead() int                                { return f.overhead }
func (f fakeAEAD) Seal(dst, nonce, plaintext, ad []byte) []byte { return nil }
func (f fakeAEAD) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	return nil, nil
}

func TestCheckAEAD(t *testing.T) {
	t.Run("wrong overhead", func(t *testing.T) {
		a := fakeAEAD{overhead: 12, nonceSize: 12}
		nonce := make([]byte, 12)
		for _, f := range []func() error{
			func() error { _, err := rawchunked.NewEncryptWriter(a, nonce, nil); return err },
			func() error { _, err := rawchunked.NewEncryptReader(a, nonce, nil); return err },
			func() error { _, err := rawchunked.NewDecryptReader(a, nonce, nil); return err },
			func() error {
				_, err := rawchunked.NewDecryptReaderAt(a, nonce, bytes.NewReader(nil), 0)
				return err
			},
		} {
			if err := f(); err == nil {
				t.Error("expected error for wrong overhead, got nil")
			}
		}
	})
	t.Run("short nonce", func(t *testing.T) {
		a := fakeAEAD{overhead: 16, nonceSize: 8}
		nonce := make([]byte, 8)
		for _, f := range []func() error{
			func() error { _, err := rawchunked.NewEncryptWriter(a, nonce, nil); return err },
			func() error { _, err := rawchunked.NewEncryptReader(a, nonce, nil); return err },
			func() error { _, err := rawchunked.NewDecryptReader(a, nonce, nil); return err },
			func() error {
				_, err := rawchunked.NewDecryptReaderAt(a, nonce, bytes.NewReader(nil), 0)
				return err
			},
		} {
			if err := f(); err == nil {
				t.Error("expected error for short nonce, got nil")
			}
		}
	})
}
