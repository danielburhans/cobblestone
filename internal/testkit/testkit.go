// Package testkit provides utilities for generating chunked-encryption test
// vectors, including the ability to construct well-formed and malformed
// ciphertexts at the byte level.
package testkit

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	mathrand "math/rand/v2"

	"filippo.io/chunked/rawchunked"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

const ChunkSize = rawchunked.ChunkSize
const ChunkOverhead = rawchunked.ChunkOverhead

const SaltSize = 24
const CommitmentSize = 32
const HeaderSize = SaltSize + CommitmentSize

// AEAD identifies the AEAD algorithm used by a test vector.
type AEAD struct {
	// Name is the IANA AEAD name, e.g. "AEAD_AES_128_GCM".
	Name string
	// KeySize is the AEAD key size in bytes.
	KeySize int
	// NonceSize is the AEAD nonce size in bytes.
	NonceSize int
	// NewAEAD constructs a cipher.AEAD from a key.
	NewAEAD func(key []byte) cipher.AEAD
	// Keystream returns the AEAD's internal keystream for a given key and nonce.
	// Encrypting this as plaintext produces an all-zeros ciphertext body.
	Keystream func(key, nonce []byte, size int) []byte
}

var AES128GCM = AEAD{
	Name: "AEAD_AES_128_GCM", KeySize: 16, NonceSize: 12,
	NewAEAD:   newAESGCM,
	Keystream: gcmKeystream,
}

var AES256GCM = AEAD{
	Name: "AEAD_AES_256_GCM", KeySize: 32, NonceSize: 12,
	NewAEAD:   newAESGCM,
	Keystream: gcmKeystream,
}

var ChaCha20Poly1305 = AEAD{
	Name: "AEAD_CHACHA20_POLY1305", KeySize: 32, NonceSize: 12,
	NewAEAD: func(key []byte) cipher.AEAD {
		a, _ := chacha20poly1305.New(key)
		return a
	},
	Keystream: chacha20Keystream,
}

func newAESGCM(key []byte) cipher.AEAD {
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return aead
}

// gcmKeystream returns the AES-CTR keystream that AES-GCM uses internally.
// AES-GCM uses AES-CTR starting at counter value 2 (counter 1 is for the tag).
func gcmKeystream(key, nonce []byte, size int) []byte {
	block, _ := aes.NewCipher(key)
	var iv [aes.BlockSize]byte
	copy(iv[:], nonce)
	binary.BigEndian.PutUint32(iv[12:], 2)
	ctr := cipher.NewCTR(block, iv[:])
	keystream := make([]byte, size)
	ctr.XORKeyStream(keystream, keystream)
	return keystream
}

// chacha20Keystream returns the ChaCha20 keystream that ChaCha20-Poly1305
// uses internally. ChaCha20-Poly1305 uses ChaCha20 starting at counter 1
// (counter 0 is used to derive the Poly1305 key).
func chacha20Keystream(key, nonce []byte, size int) []byte {
	c, _ := chacha20.NewUnauthenticatedCipher(key, nonce)
	c.SetCounter(1)
	keystream := make([]byte, size)
	c.XORKeyStream(keystream, keystream)
	return keystream
}

var TestKeyAES128 = []byte("YELLOW SUBMARINE")
var TestKeyAES256 = []byte("YELLOW SUBMARINE YELLOW SUBMARIN")
var TestKeyChaCha = []byte("YELLOW SUBMARINE YELLOW SUBMARIN")

const infoBase = "c2sp.org/chunked-encryption@v1+"

type TestVector struct {
	Buf  bytes.Buffer // the full ciphertext being constructed
	Rand func(n int) []byte

	aeadType  AEAD
	inputKey  []byte
	context   string
	aead      cipher.AEAD
	aeadKey   []byte
	baseNonce []byte
	counter   [5]byte // nonceCounterSize = (38 + 8 - 1) / 8

	payload bytes.Buffer // accumulated expected plaintext
	expect  string
	comment string
}

func NewTestVector(name string, aeadType AEAD) *TestVector {
	seed := sha256.Sum256([]byte("chunked test vector: " + name))
	rng := mathrand.NewChaCha8(seed)
	rand := func(n int) []byte {
		out := make([]byte, n)
		rng.Read(out)
		return out
	}
	key := make([]byte, aeadType.KeySize)
	copy(key, "YELLOW SUBMARINE YELLOW SUBMARIN")
	return &TestVector{Rand: rand, expect: "success", inputKey: key, aeadType: aeadType}
}

func (v *TestVector) Key(key []byte) {
	v.inputKey = key
}

func (v *TestVector) Context(ctx string) {
	v.context = ctx
}

func (v *TestVector) infoPrefix() string {
	return infoBase + v.aeadType.Name + "\x00"
}

// DeriveKeys derives the AEAD key, base nonce, and commitment from the input
// key and the given salt. It does not write anything to Buf.
func (v *TestVector) DeriveKeys(salt []byte) (commitment []byte) {
	prefix := v.infoPrefix()
	info := make([]byte, 0, len(prefix)+len(salt)+len(v.context))
	info = append(info, prefix...)
	info = append(info, salt...)
	info = append(info, v.context...)
	keySize := v.aeadType.KeySize
	nonceSize := v.aeadType.NonceSize
	out, _ := hkdf.Expand(sha256.New, v.inputKey, string(info), keySize+nonceSize+CommitmentSize)
	v.aeadKey = out[:keySize]
	v.baseNonce = out[keySize : keySize+nonceSize]
	v.aead = v.aeadType.NewAEAD(v.aeadKey)
	return out[keySize+nonceSize:]
}

// ExpandKey generates a random salt, derives keys, and writes the header
// (salt + commitment) to Buf.
func (v *TestVector) ExpandKey() {
	v.ExpandKeyWithSalt(v.Rand(SaltSize))
}

// ExpandKeyWithSalt derives keys from the given salt and writes the header
// (salt + commitment) to Buf.
func (v *TestVector) ExpandKeyWithSalt(salt []byte) {
	commitment := v.DeriveKeys(salt)
	v.Buf.Write(salt)
	v.Buf.Write(commitment)
}

func (v *TestVector) chunkNonce() []byte {
	nonce := make([]byte, v.aeadType.NonceSize)
	copy(nonce, v.baseNonce)
	counterOff := len(nonce) - len(v.counter)
	subtle.XORBytes(nonce[counterOff:], nonce[counterOff:], v.counter[:])
	return nonce
}

func (v *TestVector) incCounter() {
	for i := len(v.counter) - 1; i >= 0; i-- {
		v.counter[i]++
		if v.counter[i] != 0 {
			return
		}
	}
}

// Chunk encrypts size bytes of compressible plaintext and appends the encrypted
// chunk to Buf. The plaintext is chosen so the ciphertext body is all zeros,
// making the output highly compressible.
func (v *TestVector) Chunk(size int) {
	nonce := v.chunkNonce()
	plaintext := v.aeadType.Keystream(v.aeadKey, nonce, size)
	v.ChunkWithPlaintext(plaintext)
}

// ChunkWithPlaintext encrypts the given plaintext and appends the encrypted
// chunk to Buf. It also appends the plaintext to the expected payload.
func (v *TestVector) ChunkWithPlaintext(plaintext []byte) {
	nonce := v.chunkNonce()
	v.incCounter()
	ciphertext := v.aead.Seal(nil, nonce, plaintext, nil)
	v.Buf.Write(ciphertext)
	v.payload.Write(plaintext)
}

// SetCounter sets the chunk counter to a specific value. This is for
// constructing vectors that test counter-related edge cases.
func (v *TestVector) SetCounter(val uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], val)
	copy(v.counter[:], buf[8-len(v.counter):])
}

// AppendBytes appends arbitrary bytes to the ciphertext buffer. This is for
// constructing malformed ciphertexts (e.g., trailing garbage, short chunks).
func (v *TestVector) AppendBytes(data []byte) {
	v.Buf.Write(data)
}

// FlipByte XORs the byte at the given offset from the end of the buffer.
func (v *TestVector) FlipByte(offsetFromEnd int, mask byte) {
	b := v.Buf.Bytes()
	b[len(b)-offsetFromEnd] ^= mask
}

// Truncate removes the last n bytes from the buffer.
func (v *TestVector) Truncate(n int) {
	v.Buf.Truncate(v.Buf.Len() - n)
}

func (v *TestVector) Comment(c string) {
	v.comment = c
}

func (v *TestVector) ExpectSuccess() {
	v.expect = "success"
}

func (v *TestVector) ExpectFailure() {
	v.expect = "failure"
	v.payload.Reset()
}

// ExpectHeaderFailure marks the vector as expecting a failure during header
// processing (e.g. wrong commitment). It clears the derived key material so
// that aead_key and base_nonce are omitted from the JSON, signaling that
// raw-level tests should be skipped.
func (v *TestVector) ExpectHeaderFailure() {
	v.ExpectFailure()
	v.aeadKey = nil
	v.baseNonce = nil
}

func (v *TestVector) ExpectPartialPayload(goodBytes int) {
	v.expect = "failure"
	payload := v.payload.Bytes()
	v.payload.Reset()
	v.payload.Write(payload[:goodBytes])
}

// AEADKey returns the derived AEAD key.
func (v *TestVector) AEADKey() []byte {
	return v.aeadKey
}

// BaseNonce returns the derived base nonce.
func (v *TestVector) BaseNonce() []byte {
	return v.baseNonce
}

// AEADType returns the AEAD type for this vector.
func (v *TestVector) AEADType() AEAD {
	return v.aeadType
}

// InputKey returns the input key for this vector.
func (v *TestVector) InputKey() []byte {
	return v.inputKey
}

// ContextString returns the context for this vector.
func (v *TestVector) ContextString() string {
	return v.context
}

// Expect returns the expected outcome.
func (v *TestVector) Expect() string {
	return v.expect
}

// CommentString returns the comment.
func (v *TestVector) CommentString() string {
	return v.comment
}

// Payload returns the expected plaintext payload.
func (v *TestVector) Payload() []byte {
	return v.payload.Bytes()
}

// Ciphertext returns the constructed ciphertext.
func (v *TestVector) Ciphertext() []byte {
	return v.Buf.Bytes()
}
