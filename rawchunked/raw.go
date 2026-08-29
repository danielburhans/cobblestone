// Package rawchunked implements raw mode of c2sp.org/chunked-encryption.
//
// It assumes 16-byte AEAD overhead, and AEAD nonces of at lest 12 bytes and at
// most 32 bytes.
package rawchunked

import (
	"bytes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync/atomic"
)

const ChunkSize = 16 * 1024
const ChunkOverhead = 16
const encChunkSize = ChunkSize + ChunkOverhead
const minNonceSize = 12
const maxNonceSize = 32
const nonceCounterSize = (38 + 8 - 1) / 8
const maxChunks = 1 << 38

func EncryptedChunkCount(encryptedSize int64) (int64, error) {
	if encryptedSize < 0 || encryptedSize > math.MaxInt64-encChunkSize+1 {
		return 0, fmt.Errorf("invalid encrypted message size: %d", encryptedSize)
	}
	chunks := (encryptedSize + encChunkSize - 1) / encChunkSize

	plaintextSize := encryptedSize - chunks*ChunkOverhead
	expChunks := (plaintextSize + ChunkSize) / ChunkSize
	if expChunks != chunks {
		return 0, fmt.Errorf("invalid encrypted message size: %d", encryptedSize)
	}

	if chunks > maxChunks {
		return 0, fmt.Errorf("encrypted message too large: %d chunks, want at most %d", chunks, maxChunks)
	}
	return chunks, nil
}

func PlaintextSize(encryptedSize int64) (int64, error) {
	chunks, err := EncryptedChunkCount(encryptedSize)
	if err != nil {
		return 0, err
	}
	plaintextSize := encryptedSize - chunks*ChunkOverhead
	return plaintextSize, nil
}

func checkAEAD(a cipher.AEAD, baseNonce []byte) error {
	if a.Overhead() != ChunkOverhead {
		return fmt.Errorf("unsupported AEAD overhead: %d, want %d", a.Overhead(), ChunkOverhead)
	}
	if a.NonceSize() > maxNonceSize {
		return fmt.Errorf("unsupported AEAD nonce size: %d, want at most %d", a.NonceSize(), maxNonceSize)
	}
	if a.NonceSize() < minNonceSize {
		return fmt.Errorf("unsupported AEAD nonce size: %d, want at least %d", a.NonceSize(), minNonceSize)
	}
	if len(baseNonce) != a.NonceSize() {
		return fmt.Errorf("base nonce length %d does not match AEAD nonce size %d", len(baseNonce), a.NonceSize())
	}
	return nil
}

var errCounterOverflow = errors.New("chunked: chunk counter overflow")

func checkCounter(counter *[nonceCounterSize]byte) error {
	if counter[0] >= 0b0100_0000 {
		return errCounterOverflow
	}
	return nil
}

func incNonce(nonce *[nonceCounterSize]byte) {
	for i := len(nonce) - 1; i >= 0; i-- {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
	panic("chunked: internal error: chunk counter overflow")
}

func nonceForChunk(chunkIndex int64) *[nonceCounterSize]byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(chunkIndex))
	var nonce [nonceCounterSize]byte
	copy(nonce[:], buf[8-nonceCounterSize:])
	return &nonce
}

func aeadNonce(nonceBuf, baseNonce *[maxNonceSize]byte, counter *[nonceCounterSize]byte, a cipher.AEAD) []byte {
	nonce := nonceBuf[:a.NonceSize()]
	copy(nonce, baseNonce[:])
	counterSpace := nonce[len(nonce)-nonceCounterSize:]
	subtle.XORBytes(counterSpace, counterSpace, counter[:])
	return nonce
}

type EncryptWriter struct {
	a         cipher.AEAD
	dst       io.Writer
	buf       bytes.Buffer // plaintext
	baseNonce [maxNonceSize]byte
	counter   [nonceCounterSize]byte
	nonceBuf  [maxNonceSize]byte // scratch
	err       error
}

func NewEncryptWriter(aead cipher.AEAD, baseNonce []byte, dst io.Writer) (*EncryptWriter, error) {
	if err := checkAEAD(aead, baseNonce); err != nil {
		return nil, err
	}
	w := &EncryptWriter{a: aead, dst: dst}
	copy(w.baseNonce[:], baseNonce)
	return w, nil
}

func (w *EncryptWriter) Write(p []byte) (n int, err error) {
	if w.err != nil {
		return 0, w.err
	}
	if len(p) == 0 {
		return 0, nil
	}

	total := len(p)
	for len(p) > 0 {
		n := min(len(p), ChunkSize-w.buf.Len())
		w.buf.Write(p[:n])
		p = p[n:]

		if w.buf.Len() == ChunkSize {
			if err := w.flushChunk(); err != nil {
				w.err = err
				return 0, err
			}
			if err := checkCounter(&w.counter); err != nil {
				w.err = err
				return 0, err
			}
		}
	}
	return total, nil
}

// Close flushes the last chunk. It does not close the underlying Writer.
func (w *EncryptWriter) Close() error {
	if w.err != nil {
		return w.err
	}

	w.err = w.flushChunk()
	if w.err != nil {
		return w.err
	}

	w.err = errors.New("the EncryptWriter is closed")
	return nil
}

func (w *EncryptWriter) flushChunk() error {
	w.buf.Grow(ChunkOverhead)
	nonce := aeadNonce(&w.nonceBuf, &w.baseNonce, &w.counter, w.a)
	incNonce(&w.counter)
	ciphertext := w.a.Seal(w.buf.Bytes()[:0], nonce, w.buf.Bytes(), nil)
	_, err := w.dst.Write(ciphertext)
	w.buf.Reset()
	return err
}

type EncryptReader struct {
	a         cipher.AEAD
	src       io.Reader
	buf       bytes.Buffer // ciphertext
	baseNonce [maxNonceSize]byte
	counter   [nonceCounterSize]byte
	nonceBuf  [maxNonceSize]byte // scratch
	err       error
}

func NewEncryptReader(aead cipher.AEAD, baseNonce []byte, src io.Reader) (*EncryptReader, error) {
	if err := checkAEAD(aead, baseNonce); err != nil {
		return nil, err
	}
	r := &EncryptReader{a: aead, src: src}
	copy(r.baseNonce[:], baseNonce)
	return r, nil
}

func (r *EncryptReader) Read(p []byte) (int, error) {
	if r.buf.Len() > 0 {
		return r.buf.Read(p)
	}
	if r.err != nil {
		return 0, r.err
	}
	if len(p) == 0 {
		return 0, nil
	}

	if err := r.feedBuffer(); err != nil {
		r.err = err
		if err != io.EOF {
			r.buf.Reset()
			return 0, err
		}
	}
	return r.buf.Read(p)
}

func (r *EncryptReader) feedBuffer() error {
	if r.buf.Len() != 0 {
		panic("chunked: internal error: feedBuffer called with dirty buffer")
	}

	if err := checkCounter(&r.counter); err != nil {
		return err
	}

	// CopyN will use r.buf.ReadFrom/WriteTo to fill the buffer directly.
	_, err := io.CopyN(&r.buf, r.src, ChunkSize)
	if err != nil && err != io.EOF {
		return err
	}

	// After Grow, we know r.buf.Bytes() has enough capacity for the
	// overhead. We encrypt in place and then do a Write to include the
	// overhead in the buffer.
	r.buf.Grow(ChunkOverhead)
	plaintext := r.buf.Bytes()
	nonce := aeadNonce(&r.nonceBuf, &r.baseNonce, &r.counter, r.a)
	incNonce(&r.counter)
	r.a.Seal(plaintext[:0], nonce, plaintext, nil)
	r.buf.Write(plaintext[len(plaintext) : len(plaintext)+ChunkOverhead])

	return err
}

type DecryptReader struct {
	a         cipher.AEAD
	src       io.Reader
	buf       bytes.Buffer // ciphertext
	baseNonce [maxNonceSize]byte
	counter   [nonceCounterSize]byte
	nonceBuf  [maxNonceSize]byte // scratch
	err       error
}

func NewDecryptReader(aead cipher.AEAD, baseNonce []byte, src io.Reader) (*DecryptReader, error) {
	if err := checkAEAD(aead, baseNonce); err != nil {
		return nil, err
	}
	r := &DecryptReader{a: aead, src: src}
	copy(r.baseNonce[:], baseNonce)
	return r, nil
}

func (r *DecryptReader) Read(p []byte) (int, error) {
	if r.buf.Len() > 0 {
		return r.buf.Read(p)
	}
	if r.err != nil {
		return 0, r.err
	}
	if len(p) == 0 {
		return 0, nil
	}

	if err := r.feedBuffer(); err != nil {
		r.err = err
		if err != io.EOF {
			r.buf.Reset()
			return 0, err
		}
	}
	return r.buf.Read(p)
}

func (r *DecryptReader) feedBuffer() error {
	if r.buf.Len() != 0 {
		panic("chunked: internal error: feedBuffer called with dirty buffer")
	}

	if err := checkCounter(&r.counter); err != nil {
		return err
	}

	// CopyN will use r.buf.ReadFrom/WriteTo to fill the buffer directly.
	n, err := io.CopyN(&r.buf, r.src, encChunkSize)
	if err != nil && err != io.EOF {
		return err
	}
	if n == 0 {
		return io.ErrUnexpectedEOF
	}

	ciphertext := r.buf.Bytes()
	nonce := aeadNonce(&r.nonceBuf, &r.baseNonce, &r.counter, r.a)
	incNonce(&r.counter)
	if _, err := r.a.Open(ciphertext[:0], nonce, ciphertext, nil); err != nil {
		return err
	}
	r.buf.Truncate(len(ciphertext) - ChunkOverhead)
	return err
}

type DecryptReaderAt struct {
	a         cipher.AEAD
	src       io.ReaderAt
	baseNonce [maxNonceSize]byte
	size      int64
	cache     atomic.Pointer[cachedChunk]
}

type cachedChunk struct {
	off  int64
	data []byte
}

func readFullAt(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	switch {
	case n == len(p) && errors.Is(err, io.EOF):
		// ReadAt may return (n, io.EOF) at the end of the input.
		err = nil
	case n < len(p) && (err == nil || errors.Is(err, io.EOF)):
		// Incorrect io.ReaderAt implementation, or the source is short.
		err = io.ErrUnexpectedEOF
	}
	return err
}

func NewDecryptReaderAt(aead cipher.AEAD, baseNonce []byte, src io.ReaderAt, size int64) (*DecryptReaderAt, error) {
	if err := checkAEAD(aead, baseNonce); err != nil {
		return nil, err
	}

	r := &DecryptReaderAt{a: aead, src: src}
	copy(r.baseNonce[:], baseNonce)
	chunks, err := EncryptedChunkCount(size)
	if err != nil {
		return nil, err
	}
	r.size = size - chunks*ChunkOverhead

	// Check that size is valid by decrypting the final chunk.
	finalChunkIndex := chunks - 1
	finalChunkOff := finalChunkIndex * encChunkSize
	finalChunkSize := size - finalChunkOff
	finalChunk := make([]byte, finalChunkSize)
	if err := readFullAt(src, finalChunk, finalChunkOff); err != nil {
		return nil, fmt.Errorf("failed to read final chunk: %w", err)
	}
	var nonceBuf [maxNonceSize]byte
	nonce := aeadNonce(&nonceBuf, &r.baseNonce, nonceForChunk(finalChunkIndex), r.a)
	plaintext, err := aead.Open(finalChunk[:0], nonce[:], finalChunk, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt and authenticate final chunk: %w", err)
	}
	r.cache.Store(&cachedChunk{off: finalChunkOff, data: plaintext})

	return r, nil
}

func (r *DecryptReaderAt) ReadAt(p []byte, off int64) (n int, err error) {
	if off < 0 || off > r.size {
		return 0, fmt.Errorf("offset out of range [0:%d]: %d", r.size, off)
	}
	if len(p) == 0 {
		return 0, nil
	}
	var cacheUpdate *cachedChunk
	chunk := make([]byte, encChunkSize)
	for len(p) > 0 && off < r.size {
		chunkIndex := off / ChunkSize
		chunkOff := chunkIndex * encChunkSize
		chunkSize := min(encChunkSize, r.size-chunkIndex*ChunkSize+ChunkOverhead)

		cached := r.cache.Load()
		var plaintext []byte
		if cached != nil && cached.off == chunkOff {
			plaintext = cached.data
			cacheUpdate = nil
		} else {
			if err := readFullAt(r.src, chunk[:chunkSize], chunkOff); err != nil {
				return n, fmt.Errorf("failed to read chunk at offset %d: %w", chunkOff, err)
			}
			var nonceBuf [maxNonceSize]byte
			nonce := aeadNonce(&nonceBuf, &r.baseNonce, nonceForChunk(chunkIndex), r.a)
			var err error
			plaintext, err = r.a.Open(chunk[:0], nonce[:], chunk[:chunkSize], nil)
			if err != nil {
				return n, fmt.Errorf("failed to decrypt and authenticate chunk at offset %d: %w", chunkOff, err)
			}
			cacheUpdate = &cachedChunk{off: chunkOff, data: plaintext}
		}

		plainChunkOff := int(off - chunkIndex*ChunkSize)
		copySize := min(len(plaintext)-plainChunkOff, len(p))
		copy(p, plaintext[plainChunkOff:plainChunkOff+copySize])
		p = p[copySize:]
		off += int64(copySize)
		n += copySize
	}
	if cacheUpdate != nil {
		r.cache.Store(cacheUpdate)
	}
	if off == r.size {
		return n, io.EOF
	}
	return n, nil
}
