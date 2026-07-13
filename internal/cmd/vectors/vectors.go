package main

import "filippo.io/cobblestone/internal/testkit"

// prefixes seed the per-vector deterministic RNG (via the vector name), so
// they must not change or all the generated vectors change.
var prefixes = map[string]string{
	"AEAD_AES_128_GCM": "aes128gcm",
	"AEAD_AES_256_GCM": "aes256gcm",
}

func generateAEADVectors(tests *[]*Test, aeadType testkit.AEAD) {
	prefix := prefixes[aeadType.Name]

	// === Success vectors ===

	{
		name := prefix + "_empty_payload"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("empty message")
		v.ExpandKey()
		v.Chunk(0)
		addVector(tests, v)
	}

	{
		name := prefix + "_short_payload"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("short message, single chunk")
		v.ExpandKey()
		v.ChunkWithPlaintext([]byte("chunked"))
		addVector(tests, v)
	}

	{
		name := prefix + "_two_chunks"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("full chunk followed by short chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(1)
		addVector(tests, v)
	}

	{
		name := prefix + "_two_chunks_full"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("two full chunks followed by empty terminating chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(testkit.ChunkSize)
		v.Chunk(0)
		addVector(tests, v)
	}

	{
		name := prefix + "_three_chunks"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("two full chunks followed by short chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(testkit.ChunkSize)
		v.Chunk(1)
		addVector(tests, v)
	}

	{
		name := prefix + "_last_chunk_empty"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("full chunk followed by empty terminating chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(0)
		addVector(tests, v)
	}

	{
		name := prefix + "_257_chunks"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("256 full chunks plus short chunk, tests counter rollover past 0xFF")
		v.ExpandKey()
		for i := 0; i < 256; i++ {
			v.Chunk(testkit.ChunkSize)
		}
		v.Chunk(1)
		addVector(tests, v, "CounterRollover")
	}

	{
		name := prefix + "_258_chunks"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("257 full chunks plus short chunk, tests counter rollover past 0xFF")
		v.ExpandKey()
		for i := 0; i < 257; i++ {
			v.Chunk(testkit.ChunkSize)
		}
		v.Chunk(1)
		addVector(tests, v, "CounterRollover")
	}

	{
		name := prefix + "_context"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("short message with non-empty context string")
		v.Context("test context")
		v.ExpandKey()
		v.ChunkWithPlaintext([]byte("chunked"))
		addVector(tests, v)
	}

	{
		name := prefix + "_context_with_null"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("short message with context containing a null byte")
		v.Context("test\x00context")
		v.ExpandKey()
		v.ChunkWithPlaintext([]byte("chunked"))
		addVector(tests, v)
	}

	// === Failure vectors ===

	{
		name := prefix + "_bad_tag"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("single chunk with flipped ciphertext bit")
		v.ExpandKey()
		v.Chunk(1)
		v.FlipByte(1, 0x01)
		v.ExpectFailure()
		addVector(tests, v, "ModifiedCiphertext")
	}

	{
		name := prefix + "_bad_tag_second_chunk"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("full chunk followed by corrupted short chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(1)
		v.FlipByte(1, 0x01)
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "ModifiedCiphertext")
	}

	{
		name := prefix + "_bad_tag_second_chunk_full"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("two full chunks with empty terminator, second chunk corrupted")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(testkit.ChunkSize)
		v.Chunk(0)
		// Flip byte in second chunk (skip past the 16-byte empty terminator).
		v.FlipByte(testkit.ChunkOverhead+1, 0x01)
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "ModifiedCiphertext")
	}

	{
		name := prefix + "_bad_tag_empty_final_chunk"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("full chunk followed by empty terminating chunk with corrupted tag")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(0)
		v.FlipByte(1, 0x01)
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "ModifiedCiphertext")
	}

	{
		name := prefix + "_bad_tag_first_chunk"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("corrupted first chunk followed by valid short chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(1)
		// Flip byte in first chunk (skip past the 17-byte second chunk).
		v.FlipByte(1+testkit.ChunkOverhead+1, 0x01)
		v.ExpectFailure()
		addVector(tests, v, "ModifiedCiphertext")
	}

	{
		name := prefix + "_missing_tag"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("single chunk truncated to remove authentication tag")
		v.ExpandKey()
		v.Chunk(1)
		v.Truncate(testkit.ChunkOverhead)
		v.ExpectFailure()
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_short_chunk"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("payload shorter than one authentication tag")
		v.ExpandKey()
		v.AppendBytes(v.Rand(12))
		v.ExpectFailure()
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_trailing_garbage_long"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid chunk followed by 20 trailing bytes")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.AppendBytes(v.Rand(20))
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "TrailingData")
	}

	{
		name := prefix + "_trailing_garbage_short"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid chunk followed by 12 trailing bytes")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.AppendBytes(v.Rand(12))
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "TrailingData")
	}

	{
		name := prefix + "_no_chunks"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("header only, no encrypted chunks")
		v.ExpandKey()
		v.ExpectFailure()
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_wrong_commitment"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid ciphertext with wrong commitment")
		v.ExpandKey()
		v.Chunk(1)
		// Flip a bit in the commitment (bytes 24..56 of the header).
		v.Buf.Bytes()[testkit.SaltSize] ^= 0x01
		v.ExpectHeaderFailure()
		addVector(tests, v, "ModifiedCiphertext")
	}

	{
		name := prefix + "_wrong_key"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid ciphertext decrypted with wrong key")
		v.ExpandKey()
		v.Chunk(1)
		// Change the key after building: the ciphertext was encrypted with
		// the original key, but the vector records this different key.
		wrongKey := make([]byte, aeadType.KeySize)
		copy(wrongKey, "ORANGE SUBMARINE ORANGE SUBMARIN")
		v.Key(wrongKey)
		v.ExpectHeaderFailure()
		addVector(tests, v, "WrongKey")
	}

	{
		name := prefix + "_short_key"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid ciphertext encrypted with too-short key")
		// Set the short key before expanding, so commitment and payload
		// are valid for it. Only the key-size check should reject it.
		shortKey := make([]byte, aeadType.KeySize-1)
		copy(shortKey, "ORANGE SUBMARINE ORANGE SUBMARI")
		v.Key(shortKey)
		v.ExpandKey()
		v.Chunk(1)
		v.ExpectHeaderFailure()
		addVector(tests, v, "InvalidKeySize")
	}

	{
		name := prefix + "_long_key"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid ciphertext encrypted with too-long key")
		// Set the long key before expanding, so commitment and payload
		// are valid for it. Only the key-size check should reject it.
		longKey := make([]byte, aeadType.KeySize+1)
		copy(longKey, "ORANGE SUBMARINE ORANGE SUBMARINES")
		v.Key(longKey)
		v.ExpandKey()
		v.Chunk(1)
		v.ExpectHeaderFailure()
		addVector(tests, v, "InvalidKeySize")
	}

	{
		name := prefix + "_wrong_context"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid ciphertext decrypted with wrong context")
		v.ExpandKey()
		v.Chunk(1)
		// Change the context after building.
		v.Context("wrong context")
		v.ExpectHeaderFailure()
		addVector(tests, v, "WrongContext")
	}

	{
		name := prefix + "_wrong_salt"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid ciphertext with corrupted salt")
		v.ExpandKey()
		v.Chunk(1)
		// Flip a bit in the salt (first 24 bytes of the header).
		v.Buf.Bytes()[0] ^= 0x01
		v.ExpectHeaderFailure()
		addVector(tests, v, "ModifiedCiphertext")
	}

	{
		name := prefix + "_empty_message"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("zero-length ciphertext, too short for header")
		v.ExpectHeaderFailure()
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_short_header_no_commitment"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("only salt, no commitment")
		v.AppendBytes(v.Rand(testkit.SaltSize))
		v.ExpectHeaderFailure()
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_short_header_partial_commitment"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("salt and partial commitment (40 of 56 header bytes)")
		v.AppendBytes(v.Rand(40))
		v.ExpectHeaderFailure()
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_short_header_no_salt"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("too short to contain even the salt")
		v.AppendBytes(v.Rand(10))
		v.ExpectHeaderFailure()
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_truncated_at_chunk_boundary"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("full chunk without terminating empty chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		// A plaintext of exactly ChunkSize requires a trailing empty chunk.
		// Omitting it leaves an invalid encrypted size: N full encrypted
		// chunks where N+1 are expected.
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_truncated_mid_chunk"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("full chunk followed by second chunk truncated mid-body")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(testkit.ChunkSize)
		v.Truncate(testkit.ChunkSize / 2)
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "Truncation")
	}

	{
		name := prefix + "_swapped_chunks"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("two full chunks plus short final chunk, chunks 0 and 1 swapped")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(testkit.ChunkSize)
		v.Chunk(1)
		// Swap encrypted chunks 0 and 1 in the ciphertext buffer.
		ct := v.Buf.Bytes()
		encChunkSize := testkit.ChunkSize + testkit.ChunkOverhead
		off := testkit.HeaderSize
		tmp := make([]byte, encChunkSize)
		copy(tmp, ct[off:off+encChunkSize])
		copy(ct[off:off+encChunkSize], ct[off+encChunkSize:off+2*encChunkSize])
		copy(ct[off+encChunkSize:off+2*encChunkSize], tmp)
		v.ExpectFailure()
		addVector(tests, v, "ChunkReordering")
	}

	{
		name := prefix + "_duplicated_chunk"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("chunk 0 duplicated in place of chunk 1, followed by short final chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(testkit.ChunkSize)
		v.Chunk(1)
		// Overwrite chunk 1 with a copy of chunk 0.
		ct := v.Buf.Bytes()
		encChunkSize := testkit.ChunkSize + testkit.ChunkOverhead
		off := testkit.HeaderSize
		copy(ct[off+encChunkSize:off+2*encChunkSize], ct[off:off+encChunkSize])
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "ChunkReordering")
	}

	{
		name := prefix + "_extension_after_final"
		v := testkit.NewTestVector(name, aeadType)
		v.Comment("valid full chunk and short final chunk followed by extra encrypted chunk")
		v.ExpandKey()
		v.Chunk(testkit.ChunkSize)
		v.Chunk(1)
		v.Chunk(1) // extra chunk that must be rejected
		v.ExpectPartialPayload(testkit.ChunkSize)
		addVector(tests, v, "TrailingData")
	}
}
