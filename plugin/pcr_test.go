package plugin

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

func TestPCRBinding(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	// Test basic PCR binding
	t.Run("Create and use key with PCR binding", func(t *testing.T) {
		pcrs := &PCRSelection{
			Hash: tpm2.TPMAlgSHA256,
			PCRs: []int{0, 1, 7},
		}

		// Create identity with PCR binding
		identity, recipient, err := CreateIdentityWithPCRs(tpm, nil, pcrs)
		if err != nil {
			t.Fatalf("failed creating identity with PCRs: %v", err)
		}

		// Test encryption
		fileKey := []byte("test file key")
		wrappedFileKey, sessionKey, err := EncryptFileKey(fileKey, recipient.Pubkey)
		if err != nil {
			t.Fatalf("failed encrypting file key: %v", err)
		}

		// Test decryption with valid PCR state
		unwrappedFileKey, err := DecryptFileKeyTPM(tpm, identity, sessionKey, wrappedFileKey, nil)
		if err != nil {
			t.Fatalf("failed decrypting file key: %v", err)
		}

		if !bytes.Equal(fileKey, unwrappedFileKey) {
			t.Fatalf("filekeys are not equal")
		}
	})

	// Test PCR change detection
	t.Run("Fail decryption after PCR change", func(t *testing.T) {
		pcrs := &PCRSelection{
			Hash: tpm2.TPMAlgSHA256,
			PCRs: []int{16}, // Use PCR 16 which we can extend
		}

		// Create identity with PCR binding
		identity, recipient, err := CreateIdentityWithPCRs(tpm, nil, pcrs)
		if err != nil {
			t.Fatalf("failed creating identity with PCRs: %v", err)
		}

		// Encrypt
		fileKey := []byte("test file key")
		wrappedFileKey, sessionKey, err := EncryptFileKey(fileKey, recipient.Pubkey)
		if err != nil {
			t.Fatalf("failed encrypting file key: %v", err)
		}

		// Change PCR 16
		pcrExtend := tpm2.PCRExtend{
			PCRHandle: tpm2.AuthHandle{
				Handle: tpm2.TPMHandle(16),
				Auth:   tpm2.PasswordAuth(nil),
			},
			Digests: tpm2.TPMLDigestValues{
				Digests: []tpm2.TPMTHA{
					{
						HashAlg: tpm2.TPMAlgSHA256,
						Digest:  make([]byte, 32),
					},
				},
			},
		}
		if _, err := pcrExtend.Execute(tpm); err != nil {
			t.Fatalf("failed to extend PCR: %v", err)
		}

		// Try to decrypt - should fail
		_, err = DecryptFileKeyTPM(tpm, identity, sessionKey, wrappedFileKey, nil)
		if err == nil {
			t.Fatalf("decryption should have failed after PCR change")
		}
	})

	// Test with both PIN and PCR
	t.Run("PIN and PCR binding", func(t *testing.T) {
		pcrs := &PCRSelection{
			Hash: tpm2.TPMAlgSHA256,
			PCRs: []int{0, 1},
		}
		pin := []byte("testpin")

		// Create identity with both PIN and PCR binding
		identity, recipient, err := CreateIdentityWithPCRs(tpm, pin, pcrs)
		if err != nil {
			t.Fatalf("failed creating identity: %v", err)
		}

		// Encrypt
		fileKey := []byte("test file key")
		wrappedFileKey, sessionKey, err := EncryptFileKey(fileKey, recipient.Pubkey)
		if err != nil {
			t.Fatalf("failed encrypting file key: %v", err)
		}

		// Decrypt with correct PIN
		unwrappedFileKey, err := DecryptFileKeyTPM(tpm, identity, sessionKey, wrappedFileKey, pin)
		if err != nil {
			t.Fatalf("failed decrypting with correct PIN: %v", err)
		}

		if !bytes.Equal(fileKey, unwrappedFileKey) {
			t.Fatalf("filekeys are not equal")
		}

		// Try with wrong PIN - should fail
		_, err = DecryptFileKeyTPM(tpm, identity, sessionKey, wrappedFileKey, []byte("wrongpin"))
		if err == nil {
			t.Fatalf("decryption should have failed with wrong PIN")
		}
	})
}

func TestPCRSerialization(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	pcrs := &PCRSelection{
		Hash: tpm2.TPMAlgSHA256,
		PCRs: []int{0, 1, 7, 23},
	}

	// Create identity with PCR binding
	identity, _, err := CreateIdentityWithPCRs(tpm, nil, pcrs)
	if err != nil {
		t.Fatalf("failed creating identity: %v", err)
	}

	// Encode and decode
	encoded := EncodeIdentity(identity)
	decoded, err := DecodeIdentity(encoded)
	if err != nil {
		t.Fatalf("failed decoding identity: %v", err)
	}

	// Check PCR values match
	if decoded.PCRs == nil {
		t.Fatalf("decoded identity missing PCRs")
	}
	if decoded.PCRs.Hash != pcrs.Hash {
		t.Fatalf("hash algorithm mismatch")
	}
	if len(decoded.PCRs.PCRs) != len(pcrs.PCRs) {
		t.Fatalf("PCR count mismatch")
	}
	for i, pcr := range pcrs.PCRs {
		if decoded.PCRs.PCRs[i] != pcr {
			t.Fatalf("PCR index mismatch at position %d", i)
		}
	}
}
