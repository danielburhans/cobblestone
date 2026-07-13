// Command vectors produces the c2sp.org/chunked-encryption test vectors as a
// single JSON file in testdata/vectors.json.
//
//go:generate go run .
package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"filippo.io/cobblestone/internal/testkit"
)

type Vector struct {
	Name          string `json:"name"`
	Comment       string `json:"comment,omitempty"`
	AEAD          string `json:"aead"`
	Expect        string `json:"expect"`
	Key           string `json:"key"`
	AEADKey       string `json:"aead_key,omitempty"`
	BaseNonce     string `json:"base_nonce,omitempty"`
	Context       string `json:"context"`
	Ciphertext    []byte `json:"ciphertext"`
	Compressed    bool   `json:"compressed,omitempty"`
	PayloadSHA512 string `json:"payload_sha512,omitempty"`
	PayloadLength *int   `json:"payload_length,omitempty"`
}

type VectorFile struct {
	Vectors []Vector `json:"vectors"`
}

func addVector(vectors *[]Vector, name string, v *testkit.TestVector) {
	ciphertext := v.Ciphertext()
	compressed := false

	// Compress large ciphertexts (the compressible plaintext trick makes
	// the ciphertext all-zeros, which compresses extremely well).
	if len(ciphertext) > 2048 {
		compressed = true
		ciphertext = zlibCompress(ciphertext)
	}

	var payloadHash string
	var payloadLength *int
	payload := v.Payload()
	if v.Expect() == "success" || len(payload) > 0 {
		h := sha512.Sum512(payload)
		payloadHash = hex.EncodeToString(h[:])
		payloadLength = ptrTo(len(payload))
	}

	*vectors = append(*vectors, Vector{
		Name:          name,
		Comment:       v.CommentString(),
		AEAD:          v.AEADType().Name,
		Expect:        v.Expect(),
		Key:           hex.EncodeToString(v.InputKey()),
		AEADKey:       hex.EncodeToString(v.AEADKey()),
		BaseNonce:     hex.EncodeToString(v.BaseNonce()),
		Context:       v.ContextString(),
		Ciphertext:    ciphertext,
		Compressed:    compressed,
		PayloadSHA512: payloadHash,
		PayloadLength: payloadLength,
	})
}

func ptrTo(v int) *int { return &v }

func zlibCompress(data []byte) []byte {
	var buf bytes.Buffer
	w, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	w.Write(data)
	w.Close()
	return buf.Bytes()
}

func main() {
	log.SetFlags(0)

	var vectors []Vector

	// Test vectors will be added here as individual functions.
	generateVectors(&vectors)

	out := VectorFile{Vectors: vectors}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		log.Fatal(err)
	}

	_, thisFile, _, _ := runtime.Caller(0)
	testdataDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "testdata")
	outPath := filepath.Join(testdataDir, "vectors.json")
	if err := os.WriteFile(outPath, data, 0664); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %d vectors to %s\n", len(vectors), outPath)
}
