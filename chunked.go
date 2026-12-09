// Package cobblestone implements the chunked (or streaming) encryption scheme
// Cobblestone-128, or Cobblestone-256 as described in c2sp.org/chunked-encryption.
package cobblestone

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"io"

	"filippo.io/cobblestone/rawchunked"
)

const (
	KeySize128 = 16
	KeySize256 = 32

	KeySize = KeySize128 // (default)
)

const saltSize = 24
const commitmentSize = 32
const nonceSize = 96 / 8

// PlaintextSize returns the size of the plaintext corresponding to a given
// ciphertext size, or an error if the ciphertext size is invalid.
func PlaintextSize(ciphertextSize int64) (int64, error) {
	if ciphertextSize < saltSize+commitmentSize {
		return 0, fmt.Errorf("input too short")
	}
	return rawchunked.PlaintextSize(ciphertextSize - saltSize - commitmentSize)
}

// CiphertextSize returns the size of the ciphertext corresponding to a given
// plaintext size.
func CiphertextSize(plaintextSize int64) int64 {
	chunks := (plaintextSize + rawchunked.ChunkSize) / rawchunked.ChunkSize
	return saltSize + commitmentSize + plaintextSize + chunks*rawchunked.ChunkOverhead
}

const (
	infoPrefix128 = "c2sp.org/chunked-encryption@v1+AEAD_AES_128_GCM\x00"
	infoPrefix256 = "c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\x00"
)

type cipherSuite struct {
	keySize    int
	infoPrefix string
}

var (
	suite128 = cipherSuite{
		keySize:    KeySize128,
		infoPrefix: infoPrefix128,
	}

	suite256 = cipherSuite{
		keySize:    KeySize256,
		infoPrefix: infoPrefix256,
	}
)

func pickSuite(klen int) (suite cipherSuite, err error) {
	switch klen {
	case KeySize128:
		suite = suite128
	case KeySize256:
		suite = suite256
	default:
		return cipherSuite{}, fmt.Errorf("invalid key size: %d", klen)
	}
	return suite, nil
}

func expandKey(suite cipherSuite, key, salt []byte, context string) (aead cipher.AEAD, nonce, commitment []byte) {
	// key || base nonce || commitment = HKDF-Expand(prk = input key,
	//     info = "c2sp.org/chunked-encryption@v1+" || aead || 0x00 || salt || context)
	info := make([]byte, 0, len(suite.infoPrefix)+len(salt)+len(context))
	info = append(info, suite.infoPrefix...)
	info = append(info, salt...)
	info = append(info, context...)
	out, _ := hkdf.Expand(sha512.New, key, string(info), suite.keySize+nonceSize+commitmentSize)
	aeadKey := out[:suite.keySize]
	nonce = out[suite.keySize : suite.keySize+nonceSize]
	commitment = out[suite.keySize+nonceSize:]
	block, _ := aes.NewCipher(aeadKey)
	aead, _ = cipher.NewGCM(block)
	return
}

// NewEncryptWriter returns a WriteCloser that encrypts data written to it and
// writes the ciphertext to dst.
//
// The key must be 16 or 32 bytes long. The context is an optional string that is
// included in the key derivation and commitment, and can be used to bind the
// ciphertext to a specific context (e.g. a filename or a user ID).
//
// The caller must always call the Close method on the returned WriteCloser to
// flush the final chunk.
func NewEncryptWriter(key []byte, context string, dst io.Writer) (io.WriteCloser, error) {
	suite, err := pickSuite(len(key))
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	rand.Read(salt)
	aead, nonce, commitment := expandKey(suite, key, salt, context)
	if _, err := dst.Write(salt); err != nil {
		return nil, err
	}
	if _, err := dst.Write(commitment); err != nil {
		return nil, err
	}
	return rawchunked.NewEncryptWriter(aead, nonce, dst)
}

// NewEncryptReader returns a Reader that encrypts plaintext read from src and
// produces the ciphertext.
//
// The key must be 16 or 32 bytes long. The context is an optional string that is
// included in the key derivation and commitment, and can be used to bind the
// ciphertext to a specific context (e.g. a filename or a user ID).
func NewEncryptReader(key []byte, context string, src io.Reader) (io.Reader, error) {
	suite, err := pickSuite(len(key))
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	rand.Read(salt)
	aead, nonce, commitment := expandKey(suite, key, salt, context)
	r, err := rawchunked.NewEncryptReader(aead, nonce, src)
	if err != nil {
		return nil, err
	}
	return io.MultiReader(bytes.NewReader(salt), bytes.NewReader(commitment), r), nil
}

// NewDecryptReader returns a Reader that decrypts ciphertext read from src and
// produces the plaintext.
//
// The key must be 16 or 32 bytes long. The context is an optional string that is
// included in the key derivation and commitment, and can be used to bind the
// ciphertext to a specific context (e.g. a filename or a user ID).
func NewDecryptReader(key []byte, context string, src io.Reader) (io.Reader, error) {
	suite, err := pickSuite(len(key))
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(src, salt); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	aead, nonce, expectedCommitment := expandKey(suite, key, salt, context)
	commitment := make([]byte, commitmentSize)
	if _, err := io.ReadFull(src, commitment); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if !hmac.Equal(commitment, expectedCommitment) {
		return nil, fmt.Errorf("invalid commitment")
	}
	return rawchunked.NewDecryptReader(aead, nonce, src)
}

// NewDecryptReaderAt returns a ReaderAt that decrypts ciphertext read from src
// and produces the plaintext. The size parameter is the total size of the
// ciphertext available through src.
//
// The key must be 16 or 32 bytes long. The context is an optional string that is
// included in the key derivation and commitment, and can be used to bind the
// ciphertext to a specific context (e.g. a filename or a user ID).
func NewDecryptReaderAt(key []byte, context string, src io.ReaderAt, size int64) (io.ReaderAt, error) {
	suite, err := pickSuite(len(key))
	if err != nil {
		return nil, err
	}
	if size < saltSize+commitmentSize {
		return nil, fmt.Errorf("input too short")
	}
	salt := make([]byte, saltSize)
	if _, err := src.ReadAt(salt, 0); err != nil {
		return nil, err
	}
	aead, nonce, expectedCommitment := expandKey(suite, key, salt, context)
	commitment := make([]byte, commitmentSize)
	if _, err := src.ReadAt(commitment, saltSize); err != nil {
		return nil, err
	}
	if !hmac.Equal(commitment, expectedCommitment) {
		return nil, fmt.Errorf("invalid commitment")
	}
	rawReaderAt := io.NewSectionReader(src, saltSize+commitmentSize, size-saltSize-commitmentSize)
	return rawchunked.NewDecryptReaderAt(aead, nonce, rawReaderAt, size-saltSize-commitmentSize)
}
