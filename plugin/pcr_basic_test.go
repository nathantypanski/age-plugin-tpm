// plugin/pcr_basic_test.go
package plugin

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

func TestBasicPCRBinding(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	// Test 1: Create identity without PCR binding
	t.Run("No PCR binding", func(t *testing.T) {
		identity, recipient, err := CreateIdentity(tpm, nil)
		if err != nil {
			t.Fatalf("failed creating identity: %v", err)
		}

		// Should have no PCRs
		if identity.PCRs != nil {
			t.Fatal("identity should have no PCR binding")
		}

		// Test encryption/decryption
		fileKey := []byte("test data")
		wrapped, sessionKey, err := EncryptFileKey(fileKey, recipient.Pubkey)
		if err != nil {
			t.Fatalf("failed encrypting: %v", err)
		}

		unwrapped, err := DecryptFileKeyTPM(tpm, identity, sessionKey, wrapped, nil)
		if err != nil {
			t.Fatalf("failed decrypting: %v", err)
		}

		if !bytes.Equal(fileKey, unwrapped) {
			t.Fatal("data mismatch")
		}
	})

	// Test 2: Create identity with PCR binding
	t.Run("With PCR binding", func(t *testing.T) {
		pcrs := &PCRSelection{
			Hash: tpm2.TPMAlgSHA256,
			PCRs: []int{16}, // Use debug PCR
		}

		identity, recipient, err := CreateIdentityWithPCRs(tpm, nil, pcrs)
		if err != nil {
			t.Fatalf("failed creating identity with PCRs: %v", err)
		}

		// Should have PCR binding
		if identity.PCRs == nil {
			t.Fatal("identity should have PCR binding")
		}
		if len(identity.PCRs.PCRs) != 1 || identity.PCRs.PCRs[0] != 16 {
			t.Fatal("PCR binding mismatch")
		}

		// Test encryption/decryption
		fileKey := []byte("pcr bound data")
		wrapped, sessionKey, err := EncryptFileKey(fileKey, recipient.Pubkey)
		if err != nil {
			t.Fatalf("failed encrypting: %v", err)
		}

		unwrapped, err := DecryptFileKeyTPM(tpm, identity, sessionKey, wrapped, nil)
		if err != nil {
			t.Fatalf("failed decrypting: %v", err)
		}

		if !bytes.Equal(fileKey, unwrapped) {
			t.Fatal("data mismatch")
		}
	})

	// Test 3: Identity serialization with PCRs
	t.Run("PCR serialization", func(t *testing.T) {
		pcrs := &PCRSelection{
			Hash: tpm2.TPMAlgSHA256,
			PCRs: []int{0, 7, 14},
		}

		identity, _, err := CreateIdentityWithPCRs(tpm, nil, pcrs)
		if err != nil {
			t.Fatalf("failed creating identity: %v", err)
		}

		// Encode and decode
		encoded := EncodeIdentity(identity)
		decoded, err := DecodeIdentity(encoded)
		if err != nil {
			t.Fatalf("failed decoding: %v", err)
		}

		// Verify PCRs match
		if decoded.PCRs == nil {
			t.Fatal("decoded identity missing PCRs")
		}
		if len(decoded.PCRs.PCRs) != len(pcrs.PCRs) {
			t.Fatal("PCR count mismatch")
		}
		for i, pcr := range pcrs.PCRs {
			if decoded.PCRs.PCRs[i] != pcr {
				t.Fatalf("PCR mismatch at index %d", i)
			}
		}
	})
}
