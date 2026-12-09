package cobblestone_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"
	"testing/iotest"

	"filippo.io/cobblestone"
	"filippo.io/cobblestone/rawchunked"
)

const cs = rawchunked.ChunkSize
const overhead = rawchunked.ChunkOverhead
const headerSize = 56 // salt (24) + commitment (32)

func newKey(t *testing.T, keySize int) []byte {
	t.Helper()
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestRoundTrip(t *testing.T) {
	if testing.Short() {
		testRoundTrip(t, cobblestone.KeySize, 70, cs+1000)
		return
	}

	for _, keySize := range []int{cobblestone.KeySize128, cobblestone.KeySize256} {
		for _, length := range []int{0, 1000, cs - 1, cs, cs + 1, cs + 100, 2 * cs, 2*cs + 500} {
			for _, stepSize := range []int{512, 600, 1000, cs - 1, cs, cs + 1} {
				t.Run(fmt.Sprintf("len=%d,step=%d", length, stepSize), func(t *testing.T) {
					testRoundTrip(t, keySize, stepSize, length)
				})
			}
		}
	}

	length, stepSize := 2*cs+500, 1
	t.Run(fmt.Sprintf("len=%d,step=%d", length, stepSize), func(t *testing.T) {
		testRoundTrip(t, cobblestone.KeySize, stepSize, length)
	})
}

func testRoundTrip(t *testing.T, keySize, stepSize, length int) {
	src := make([]byte, length)
	if _, err := rand.Read(src); err != nil {
		t.Fatal(err)
	}
	key := newKey(t, keySize)
	context := "test context"
	var ciphertext []byte

	t.Run("EncryptWriter", func(t *testing.T) {
		buf := &bytes.Buffer{}
		w, err := cobblestone.NewEncryptWriter(key, context, buf)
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

		// Verify ciphertext size matches CiphertextSize.
		if int64(len(ciphertext)) != cobblestone.CiphertextSize(int64(length)) {
			t.Errorf("ciphertext size %d, CiphertextSize returned %d",
				len(ciphertext), cobblestone.CiphertextSize(int64(length)))
		}
	})

	t.Run("DecryptReader", func(t *testing.T) {
		r, err := cobblestone.NewDecryptReader(key, context, bytes.NewReader(ciphertext))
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
			r, _ := cobblestone.NewDecryptReader(key, context, bytes.NewReader(ciphertext))
			if err := iotest.TestReader(r, src); err != nil {
				t.Error("iotest.TestReader error on DecryptReader:", err)
			}
		})
	})

	t.Run("DecryptReaderAt", func(t *testing.T) {
		rAt, err := cobblestone.NewDecryptReaderAt(key, context, bytes.NewReader(ciphertext), int64(len(ciphertext)))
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
		er, err := cobblestone.NewEncryptReader(key, context, bytes.NewReader(src))
		if err != nil {
			t.Fatal(err)
		}

		erCiphertext, err := io.ReadAll(er)
		if err != nil {
			t.Fatal(err)
		}

		// Verify size.
		if int64(len(erCiphertext)) != cobblestone.CiphertextSize(int64(length)) {
			t.Errorf("EncryptReader ciphertext size %d, CiphertextSize returned %d",
				len(erCiphertext), cobblestone.CiphertextSize(int64(length)))
		}

		// Verify the EncryptReader output decrypts correctly.
		r, err := cobblestone.NewDecryptReader(key, context, bytes.NewReader(erCiphertext))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, src) {
			t.Error("EncryptReader round-trip data mismatch")
		}
	})
}

func TestContext(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)
	plaintext := []byte("hello world")

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "context-A", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	// Decrypt with correct context.
	r, err := cobblestone.NewDecryptReader(key, "context-A", bytes.NewReader(ciphertext))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Error("correct context: data mismatch")
	}

	// Decrypt with wrong context should fail (commitment mismatch).
	_, err = cobblestone.NewDecryptReader(key, "context-B", bytes.NewReader(ciphertext))
	if err == nil {
		t.Error("wrong context: expected error, got nil")
	}

	// Decrypt with empty context should fail.
	_, err = cobblestone.NewDecryptReader(key, "", bytes.NewReader(ciphertext))
	if err == nil {
		t.Error("empty context: expected error, got nil")
	}
}

func TestWrongKey(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)
	plaintext := []byte("hello world")

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "ctx", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	wrongKey := newKey(t, cobblestone.KeySize)
	_, err = cobblestone.NewDecryptReader(wrongKey, "ctx", bytes.NewReader(ciphertext))
	if err == nil {
		t.Error("wrong key: expected error, got nil")
	}

	_, err = cobblestone.NewDecryptReaderAt(wrongKey, "ctx", bytes.NewReader(ciphertext), int64(len(ciphertext)))
	if err == nil {
		t.Error("wrong key ReaderAt: expected error, got nil")
	}
}

func TestInvalidKeySize(t *testing.T) {
	for _, size := range []int{0, 1, 15, 17, 31, 33} {
		key := make([]byte, size)
		_, err := cobblestone.NewEncryptWriter(key, "", &bytes.Buffer{})
		if err == nil {
			t.Errorf("NewEncryptWriter accepted key size %d", size)
		}
		_, err = cobblestone.NewEncryptReader(key, "", bytes.NewReader(nil))
		if err == nil {
			t.Errorf("NewEncryptReader accepted key size %d", size)
		}
		_, err = cobblestone.NewDecryptReader(key, "", bytes.NewReader(make([]byte, 100)))
		if err == nil {
			t.Errorf("NewDecryptReader accepted key size %d", size)
		}
		_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(make([]byte, 100)), 100)
		if err == nil {
			t.Errorf("NewDecryptReaderAt accepted key size %d", size)
		}
	}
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
	key := newKey(t, cobblestone.KeySize)
	context := "test"

	// Create plaintext spanning exactly 3 chunks: 2 full chunks + partial third
	plaintextSize := 2*cs + 500
	plaintext := make([]byte, plaintextSize)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	// Encrypt
	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, context, buf)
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

	// Create DecryptReaderAt (this reads header and caches the final chunk)
	ra, err := cobblestone.NewDecryptReaderAt(key, context, tracker, int64(len(ciphertext)))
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
	p = make([]byte, 1000)
	n, err = ra.ReadAt(p, int64(2*cs+400))
	if err != io.EOF {
		t.Errorf("span last+beyond: got err=%v, want EOF", err)
	}
	wantN := 500 - 400
	if n != wantN {
		t.Errorf("span last+beyond: got n=%d, want %d", n, wantN)
	}
	if !bytes.Equal(p[:n], plaintext[2*cs+400:]) {
		t.Error("span last+beyond: data mismatch")
	}

	// Test 11: Read spanning second+last chunk and beyond
	tracker.reset()
	p = make([]byte, cs+1000)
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
	checkRead("one byte at cs-1", int64(cs-1), 1, 1, false, false)
	checkRead("one byte at cs", int64(cs), 1, 1, false, true)
	checkRead("one byte at 2*cs-1", int64(2*cs-1), 1, 1, false, false)
	checkRead("one byte at 2*cs", int64(2*cs), 1, 1, false, true)
	checkRead("last byte", int64(plaintextSize-1), 1, 1, true, false)

	// Test 17: Read crossing exactly one chunk boundary
	checkRead("cross boundary 0-1", int64(cs-50), 100, 100, false, true)
	checkRead("cross boundary 1-2", int64(2*cs-50), 100, 100, false, true)
}

func TestDecryptReaderAtEmpty(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext := buf.Bytes()

	ra, err := cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(ciphertext), int64(len(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}

	p := make([]byte, 100)
	n, err := ra.ReadAt(p, 0)
	if err != io.EOF {
		t.Errorf("empty read: got err=%v, want EOF", err)
	}
	if n != 0 {
		t.Errorf("empty read: got n=%d, want 0", n)
	}

	p = make([]byte, 0)
	n, err = ra.ReadAt(p, 0)
	if err != nil {
		t.Errorf("empty zero-length: got err=%v, want nil", err)
	}
	if n != 0 {
		t.Errorf("empty zero-length: got n=%d, want 0", n)
	}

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
	key := newKey(t, cobblestone.KeySize)

	plaintext := make([]byte, 1000)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	tracker := &trackingReaderAt{r: bytes.NewReader(ciphertext)}
	ra, err := cobblestone.NewDecryptReaderAt(key, "", tracker, int64(len(ciphertext)))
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
	key := newKey(t, cobblestone.KeySize)

	plaintext := make([]byte, 2*cs)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	ra, err := cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(ciphertext), int64(len(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}

	// Read last byte of second chunk
	p := make([]byte, 1)
	n, err := ra.ReadAt(p, int64(2*cs-1))
	if err != io.EOF {
		t.Errorf("last byte: got err=%v, want EOF", err)
	}
	if n != 1 || p[0] != plaintext[2*cs-1] {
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

func TestDecryptReaderAtCorrupted(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)

	plaintext := make([]byte, 2*cs+500)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := bytes.Clone(buf.Bytes())

	// Corrupt salt — should fail commitment check.
	corruptedSalt := bytes.Clone(ciphertext)
	corruptedSalt[0] ^= 0xFF
	_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(corruptedSalt), int64(len(corruptedSalt)))
	if err == nil {
		t.Error("corrupted salt: expected error, got nil")
	}

	// Corrupt commitment — should fail commitment check.
	corruptedCommitment := bytes.Clone(ciphertext)
	corruptedCommitment[30] ^= 0xFF
	_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(corruptedCommitment), int64(len(corruptedCommitment)))
	if err == nil {
		t.Error("corrupted commitment: expected error, got nil")
	}

	// Corrupt final chunk — should fail in constructor.
	corruptedFinal := bytes.Clone(ciphertext)
	corruptedFinal[len(corruptedFinal)-10] ^= 0xFF
	_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(corruptedFinal), int64(len(corruptedFinal)))
	if err == nil {
		t.Error("corrupted final: expected error, got nil")
	}

	// Corrupt first chunk — should fail on read.
	corruptedFirst := bytes.Clone(ciphertext)
	corruptedFirst[headerSize+10] ^= 0xFF
	ra, err := cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(corruptedFirst), int64(len(corruptedFirst)))
	if err != nil {
		t.Fatalf("corrupted first constructor: unexpected error: %v", err)
	}
	p := make([]byte, 100)
	_, err = ra.ReadAt(p, 0)
	if err == nil {
		t.Error("corrupted first read: expected error, got nil")
	}
}

func TestDecryptReaderAtConcurrent(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)

	plaintextSize := 2*cs + 500
	plaintext := make([]byte, plaintextSize)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	ra, err := cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(ciphertext), int64(len(ciphertext)))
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
					if n != 100 || !bytes.Equal(p, plaintext[off:off+100]) {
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
					chunkIdx := id % 3
					off := int64(chunkIdx*cs + (i % 400))
					size := 100
					if off+int64(size) > int64(plaintextSize) {
						size = plaintextSize - int(off)
					}
					p := make([]byte, size)
					n, err := ra.ReadAt(p, off)
					if n == size && err == io.EOF {
						err = nil
					}
					if err != nil {
						errc <- fmt.Errorf("goroutine %d iter %d: off=%d: %v", id, i, off, err)
						return
					}
					if n != size || !bytes.Equal(p[:n], plaintext[off:off+int64(n)]) {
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
					boundary := (id%2 + 1) * cs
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
					if n != size || !bytes.Equal(p[:n], plaintext[off:off+int64(n)]) {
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

func TestSizeFunctions(t *testing.T) {
	encChunkSize := int64(cs + overhead)

	t.Run("CiphertextSize", func(t *testing.T) {
		tests := []struct {
			plaintext  int64
			ciphertext int64
		}{
			{0, headerSize + overhead},                             // empty: 56 + 16 = 72
			{1, headerSize + 1 + overhead},                         // 1 byte: 56 + 17 = 73
			{int64(cs - 1), headerSize + int64(cs-1) + overhead},   // just under chunk
			{int64(cs), headerSize + int64(cs) + 2*overhead},       // exactly one chunk: needs empty final
			{int64(cs + 1), headerSize + int64(cs+1) + 2*overhead}, // just over chunk
			{int64(2 * cs), headerSize + int64(2*cs) + 3*overhead}, // exactly two chunks
		}
		for _, tt := range tests {
			got := cobblestone.CiphertextSize(tt.plaintext)
			if got != tt.ciphertext {
				t.Errorf("CiphertextSize(%d) = %d, want %d", tt.plaintext, got, tt.ciphertext)
			}
		}
	})

	t.Run("PlaintextSize", func(t *testing.T) {
		// Roundtrip: PlaintextSize(CiphertextSize(pt)) == pt
		for _, pt := range []int64{0, 1, int64(cs - 1), int64(cs), int64(cs + 1), int64(2 * cs), int64(2*cs + 500)} {
			ct := cobblestone.CiphertextSize(pt)
			got, err := cobblestone.PlaintextSize(ct)
			if err != nil {
				t.Errorf("PlaintextSize(CiphertextSize(%d)): %v", pt, err)
			}
			if got != pt {
				t.Errorf("PlaintextSize(CiphertextSize(%d)) = %d, want %d", pt, got, pt)
			}
		}
	})

	t.Run("PlaintextSize invalid", func(t *testing.T) {
		// Too short for header, or negative.
		for _, size := range []int64{-1, 0, 1, 55} {
			_, err := cobblestone.PlaintextSize(size)
			if err == nil {
				t.Errorf("PlaintextSize(%d): expected error", size)
			}
		}

		// Sizes that would overflow the chunk count computation.
		for _, size := range []int64{math.MaxInt64, math.MaxInt64 - 200} {
			_, err := cobblestone.PlaintextSize(size)
			if err == nil {
				t.Errorf("PlaintextSize(%d): expected error", size)
			}
		}

		// Header present but no valid chunk data.
		// 56 bytes = header only, raw payload = 0 → invalid.
		_, err := cobblestone.PlaintextSize(headerSize)
		if err == nil {
			t.Error("PlaintextSize(56): expected error")
		}

		// Full final chunk (raw payload is exact multiple of encChunkSize).
		// Per spec, final chunk must be short.
		_, err = cobblestone.PlaintextSize(headerSize + encChunkSize)
		if err == nil {
			t.Error("PlaintextSize with full final chunk: expected error")
		}
		_, err = cobblestone.PlaintextSize(headerSize + 2*encChunkSize)
		if err == nil {
			t.Error("PlaintextSize with 2 full chunks: expected error")
		}

		// Spec implementation notes: "any message of encrypted length
		// 56 + k * (16 KiB + len(tag)) is truncated"
		for k := int64(1); k <= 3; k++ {
			size := headerSize + k*encChunkSize
			_, err := cobblestone.PlaintextSize(size)
			if err == nil {
				t.Errorf("PlaintextSize(%d) [k=%d]: expected error for truncated size", size, k)
			}
		}

		// Spec: "any message of encrypted length > 56 + k * (16 KiB + len(tag))
		// and < 56 + k * (16 KiB + len(tag)) + len(tag) is invalid"
		for k := int64(0); k <= 2; k++ {
			base := headerSize + k*encChunkSize
			for delta := int64(1); delta < overhead; delta++ {
				size := base + delta
				_, err := cobblestone.PlaintextSize(size)
				if err == nil {
					t.Errorf("PlaintextSize(%d) [k=%d, delta=%d]: expected error for invalid size", size, k, delta)
				}
			}
		}
	})

	t.Run("max chunks", func(t *testing.T) {
		const maxChunks = 1 << 38

		// Exactly 2^38 chunks: valid.
		validRawSize := (maxChunks-1)*encChunkSize + int64(overhead)
		validSize := headerSize + validRawSize
		pt, err := cobblestone.PlaintextSize(validSize)
		if err != nil {
			t.Fatalf("PlaintextSize at max chunks: %v", err)
		}
		expectedPt := (maxChunks - 1) * int64(cs)
		if pt != expectedPt {
			t.Fatalf("PlaintextSize at max chunks: got %d, want %d", pt, expectedPt)
		}

		// Verify roundtrip.
		if cobblestone.CiphertextSize(pt) != validSize {
			t.Fatalf("CiphertextSize roundtrip failed at max chunks")
		}

		// 2^38 + 1 chunks: invalid.
		overRawSize := maxChunks*encChunkSize + int64(overhead)
		overSize := headerSize + overRawSize
		_, err = cobblestone.PlaintextSize(overSize)
		if err == nil {
			t.Error("PlaintextSize should reject 2^38 + 1 chunks")
		}
	})
}

func TestDecryptReaderAtInvalidSize(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)

	plaintext := make([]byte, 1000)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	// Wrong size (too small).
	_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(ciphertext), int64(len(ciphertext)-1))
	if err == nil {
		t.Error("wrong size (small): expected error, got nil")
	}

	// Wrong size (too large).
	_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(ciphertext), int64(len(ciphertext)+1))
	if err == nil {
		t.Error("wrong size (large): expected error, got nil")
	}

	// Too short for header.
	_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(nil), 10)
	if err == nil {
		t.Error("too short: expected error, got nil")
	}
}

func TestDecryptReaderAtTruncated(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)

	plaintext := make([]byte, 2*cs+500)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	// Truncate ciphertext but lie about size.
	truncated := ciphertext[:len(ciphertext)-100]
	_, err = cobblestone.NewDecryptReaderAt(key, "", bytes.NewReader(truncated), int64(len(ciphertext)))
	if err == nil {
		t.Error("truncated: expected error, got nil")
	}
}

func TestShortFinalChunk(t *testing.T) {
	key := newKey(t, cobblestone.KeySize)

	// Encrypt a message that produces a full final chunk (exactly cs bytes),
	// requiring an empty trailing chunk.
	plaintext := make([]byte, cs)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	w, err := cobblestone.NewEncryptWriter(key, "", buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plaintext)
	w.Close()
	ciphertext := buf.Bytes()

	// Verify ciphertext has header + 2 encrypted chunks.
	encChunkSize := cs + overhead
	expectedLen := headerSize + encChunkSize + overhead
	if len(ciphertext) != expectedLen {
		t.Fatalf("expected ciphertext length %d, got %d", expectedLen, len(ciphertext))
	}

	t.Run("valid", func(t *testing.T) {
		r, err := cobblestone.NewDecryptReader(key, "", bytes.NewReader(ciphertext))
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
		// Remove the empty final chunk.
		truncated := ciphertext[:headerSize+encChunkSize]
		r, err := cobblestone.NewDecryptReader(key, "", bytes.NewReader(truncated))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(r)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("truncated message with full final chunk: got err=%v, want io.ErrUnexpectedEOF", err)
		}
	})
}
