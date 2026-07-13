// Command vectors produces the c2sp.org/chunked-encryption test vectors as
// JSON files in testdata/vectors_aes_{128,256}_gcm.json, in the Wycheproof
// format (see testvectors_v1/c2sp_chunked_encryption_aes_{128,256}_gcm_test.json).
//
//go:generate go run .
package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"filippo.io/cobblestone/internal/testkit"
)

type TestFile struct {
	Algorithm     string          `json:"algorithm"`
	Header        []string        `json:"header"`
	Notes         map[string]Note `json:"notes"`
	NumberOfTests int             `json:"numberOfTests"`
	Schema        string          `json:"schema"`
	TestGroups    []*TestGroup    `json:"testGroups"`
}

type Note struct {
	BugType     string `json:"bugType"`
	Description string `json:"description"`
}

type TestGroup struct {
	Type   string  `json:"type"`
	AEAD   string  `json:"aead"`
	SHA    string  `json:"sha"`
	Source Source  `json:"source"`
	Tests  []*Test `json:"tests"`
}

type Source struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Test struct {
	TcID      int      `json:"tcId"`
	Comment   string   `json:"comment"`
	Key       string   `json:"key"`
	Ctx       string   `json:"ctx"`
	Ct        string   `json:"ct"`
	AEADKey   string   `json:"aeadKey,omitempty"`
	BaseNonce string   `json:"baseNonce,omitempty"`
	MsgLength *int     `json:"msgLength,omitempty"`
	MsgSha512 string   `json:"msgSha512,omitempty"`
	Result    string   `json:"result"`
	Flags     []string `json:"flags"`
}

var notes = map[string]Note{
	"CounterRollover": {
		BugType:     "EDGE_CASE",
		Description: "The message is long enough that the chunk counter XOR'd into the nonce crosses a byte boundary. Implementations with an incorrect counter encoding may fail to decrypt this valid message.",
	},
	"ModifiedCiphertext": {
		BugType:     "AUTH_BYPASS",
		Description: "Part of the ciphertext (a chunk body, an authentication tag, the salt, or the commitment) was modified. Decryption must fail.",
	},
	"Truncation": {
		BugType:     "AUTH_BYPASS",
		Description: "The ciphertext has an invalid (e.g. truncated) length: it may be missing part of the header, part of a chunk, an authentication tag, or the required short final chunk. Decryption must fail.",
	},
	"TrailingData": {
		BugType:     "AUTH_BYPASS",
		Description: "The ciphertext has extra data (garbage bytes or even a validly encrypted chunk) after the short final chunk. Decryption must fail.",
	},
	"ChunkReordering": {
		BugType:     "AUTH_BYPASS",
		Description: "Encrypted chunks were reordered or duplicated. The per-chunk nonce derivation must cause decryption to fail.",
	},
	"WrongKey": {
		BugType:     "MISSING_STEP",
		Description: "A valid ciphertext decrypted with a different key: the commitment check must reject it before any chunk is decrypted.",
	},
	"WrongContext": {
		BugType:     "MISSING_STEP",
		Description: "A valid ciphertext decrypted with a different context: the commitment check must reject it before any chunk is decrypted.",
	},
	"InvalidKeySize": {
		BugType:     "BASIC",
		Description: "The input key length doesn't match the AEAD key size, and must be rejected.",
	},
	"PartialPlaintext": {
		BugType:     "FUNCTIONALITY",
		Description: "The ciphertext is invalid, but it starts with validly encrypted chunks: msgLength and msgSha512 describe the longest valid message prefix. Streaming implementations may produce that prefix before detecting the error, but must eventually fail and keep failing.",
	},
	"HeaderFailure": {
		BugType:     "FUNCTIONALITY",
		Description: "The ciphertext must be rejected while processing the header (because of its length, the key size, or the commitment check), before any chunk is decrypted. aeadKey and baseNonce are omitted, and raw mode does not apply.",
	},
	"ValidFinalChunk": {
		BugType:     "FUNCTIONALITY",
		Description: "The ciphertext is invalid, but its final chunk is validly encrypted at the correct index: authenticating the message length by decrypting the final chunk (e.g. to seek from the end) may succeed. It must fail for all other invalid vectors.",
	},
}

func addVector(tests *[]*Test, v *testkit.TestVector, flags ...string) {
	var result string
	switch v.Expect() {
	case "success":
		result = "valid"
	case "failure":
		result = "invalid"
	default:
		log.Fatalf("unknown expect value: %q", v.Expect())
	}

	var msgHash string
	var msgLength *int
	payload := v.Payload()
	if result == "valid" || len(payload) > 0 {
		h := sha512.Sum512(payload)
		msgHash = hex.EncodeToString(h[:])
		msgLength = ptrTo(len(payload))
	}
	if result == "invalid" && msgLength != nil {
		flags = append(flags, "PartialPlaintext")
	}
	// ExpectHeaderFailure clears the derived key material.
	if result == "invalid" && len(v.AEADKey()) == 0 {
		flags = append(flags, "HeaderFailure")
	}
	if result == "invalid" && validFinalChunk(v) {
		flags = append(flags, "ValidFinalChunk")
	}
	if flags == nil {
		flags = []string{}
	}
	for _, f := range flags {
		if _, ok := notes[f]; !ok {
			log.Fatalf("flag %q has no notes entry", f)
		}
	}

	*tests = append(*tests, &Test{
		Comment:   v.CommentString(),
		Key:       hex.EncodeToString(v.InputKey()),
		Ctx:       hex.EncodeToString([]byte(v.ContextString())),
		Ct:        hex.EncodeToString(zlibCompress(v.Ciphertext())),
		AEADKey:   hex.EncodeToString(v.AEADKey()),
		BaseNonce: hex.EncodeToString(v.BaseNonce()),
		MsgLength: msgLength,
		MsgSha512: msgHash,
		Result:    result,
		Flags:     flags,
	})
}

func ptrTo(v int) *int { return &v }

// validFinalChunk reports whether the ciphertext has a final chunk of valid
// encrypted length that decrypts successfully at its index, i.e. whether
// authenticating the message length by decrypting the final chunk (e.g. to
// seek from the end) may succeed.
func validFinalChunk(v *testkit.TestVector) bool {
	if len(v.AEADKey()) == 0 {
		return false
	}
	ct := v.Ciphertext()
	if len(ct) < testkit.HeaderSize {
		return false
	}
	body := ct[testkit.HeaderSize:]
	encChunkSize := testkit.ChunkSize + testkit.ChunkOverhead
	finalLen := len(body) % encChunkSize
	if finalLen < testkit.ChunkOverhead {
		// Either the final short chunk is missing (finalLen == 0), or it's
		// too short to contain an authentication tag.
		return false
	}
	index := len(body) / encChunkSize
	nonce := slices.Clone(v.BaseNonce())
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(index))
	subtle.XORBytes(nonce[len(nonce)-8:], nonce[len(nonce)-8:], counter[:])
	aead := v.AEADType().NewAEAD(v.AEADKey())
	_, err := aead.Open(nil, nonce, body[len(body)-finalLen:], nil)
	return err == nil
}

func zlibCompress(data []byte) []byte {
	var buf bytes.Buffer
	w, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	w.Write(data)
	w.Close()
	return buf.Bytes()
}

func main() {
	log.SetFlags(0)

	_, thisFile, _, _ := runtime.Caller(0)
	rootDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "..")

	gitCmd := exec.Command("git", "rev-parse", "HEAD")
	gitCmd.Dir = rootDir
	gitHash, err := gitCmd.Output()
	if err != nil {
		log.Fatalf("git rev-parse HEAD: %v", err)
	}
	source := Source{
		Name:    "filippo.io/cobblestone",
		Version: strings.TrimSpace(string(gitHash)),
	}

	for _, tc := range []struct {
		aeadType  testkit.AEAD
		algorithm string
		file      string
	}{
		{testkit.AES128GCM, "Cobblestone-128", "vectors_aes_128_gcm.json"},
		{testkit.AES256GCM, "Cobblestone-256", "vectors_aes_256_gcm.json"},
	} {
		group := &TestGroup{
			Type:   "ChunkedEncryption",
			AEAD:   tc.aeadType.Name,
			SHA:    "SHA-512",
			Source: source,
		}
		generateAEADVectors(&group.Tests, tc.aeadType)

		out := &TestFile{
			Algorithm: tc.algorithm,
			Header: []string{
				"Test vectors of type ChunkedEncryption are meant for the decryption of " +
					tc.algorithm + " (c2sp.org/chunked-encryption) messages",
				"See doc/c2sp_chunked_encryption.md for details on how to apply these test vectors.",
			},
			Notes:      notes,
			Schema:     "c2sp_chunked_encryption_schema.json",
			TestGroups: []*TestGroup{group},
		}

		for _, test := range group.Tests {
			out.NumberOfTests++
			test.TcID = out.NumberOfTests
		}

		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			log.Fatal(err)
		}

		outPath := filepath.Join(rootDir, "testdata", tc.file)
		if err := os.WriteFile(outPath, buf.Bytes(), 0664); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("wrote %d vectors to %s\n", out.NumberOfTests, outPath)
	}
}
