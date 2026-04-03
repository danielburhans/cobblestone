package main

import "filippo.io/chunked/internal/testkit"

func generateVectors(vectors *[]Vector) {
	// === AES-128-GCM ===

	{
		name := "aes128gcm_empty_payload"
		v := testkit.NewTestVector(name, testkit.AES128GCM)
		v.Comment("empty message")
		v.ExpandKey()
		v.Chunk(0)
		addVector(vectors, name, v)
	}

	{
		name := "aes128gcm_short_payload"
		v := testkit.NewTestVector(name, testkit.AES128GCM)
		v.Comment("short message, single chunk")
		v.ExpandKey()
		v.ChunkWithPlaintext([]byte("chunked"))
		addVector(vectors, name, v)
	}

	// === AES-256-GCM ===

	{
		name := "aes256gcm_empty_payload"
		v := testkit.NewTestVector(name, testkit.AES256GCM)
		v.Comment("empty message")
		v.ExpandKey()
		v.Chunk(0)
		addVector(vectors, name, v)
	}

	{
		name := "aes256gcm_short_payload"
		v := testkit.NewTestVector(name, testkit.AES256GCM)
		v.Comment("short message, single chunk")
		v.ExpandKey()
		v.ChunkWithPlaintext([]byte("chunked"))
		addVector(vectors, name, v)
	}

	// === ChaCha20-Poly1305 ===

	{
		name := "chacha20poly1305_empty_payload"
		v := testkit.NewTestVector(name, testkit.ChaCha20Poly1305)
		v.Comment("empty message")
		v.ExpandKey()
		v.Chunk(0)
		addVector(vectors, name, v)
	}

	{
		name := "chacha20poly1305_short_payload"
		v := testkit.NewTestVector(name, testkit.ChaCha20Poly1305)
		v.Comment("short message, single chunk")
		v.ExpandKey()
		v.ChunkWithPlaintext([]byte("age"))
		addVector(vectors, name, v)
	}
}
