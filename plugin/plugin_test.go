package plugin

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/google/go-tpm/tpm2/transport/simulator"
)

func TestPCRBinding(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	// Test cases for PCR binding
	cases := []struct {
		name       string
		pcrSel     *PCRSelection
		filekey    []byte
		shouldWork bool
		desc       string
	}{
		{
			name:       "no PCR binding",
			pcrSel:     nil,
			filekey:    []byte("test filekey no pcr"),
			shouldWork: true,
			desc:       "Standard key without PCR binding should work",
		},
		{
			name: "PCR 0,1,7 binding",
			pcrSel: &PCRSelection{
				PCRs: []int{0, 1, 7},
			},
			filekey:    []byte("test filekey with pcr"),
			shouldWork: true,
			desc:       "Key bound to PCRs 0,1,7 should work with matching PCR values",
		},
		{
			name: "Single PCR binding",
			pcrSel: &PCRSelection{
				PCRs: []int{16},
			},
			filekey:    []byte("test filekey single pcr"),
			shouldWork: true,
			desc:       "Key bound to single PCR should work",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Create identity with PCR binding
			identity, recipient, err := CreateIdentity(tpm, nil, tc.pcrSel)
			if err != nil {
				t.Fatalf("Failed to create identity: %v", err)
			}

			// Test encoding/decoding of identity preserves PCR info
			encoded := EncodeIdentity(identity)
			decoded, err := DecodeIdentity(encoded)
			if err != nil {
				t.Fatalf("Failed to decode identity: %v", err)
			}

			// Verify PCR information is preserved
			if tc.pcrSel == nil {
				if decoded.PCRs != nil {
					t.Fatalf("Expected no PCR binding, but got: %v", decoded.PCRs)
				}
			} else {
				if decoded.PCRs == nil {
					t.Fatalf("Expected PCR binding, but got nil")
				}
				if len(decoded.PCRs.PCRs) != len(tc.pcrSel.PCRs) {
					t.Fatalf("PCR count mismatch: expected %d, got %d",
						len(tc.pcrSel.PCRs), len(decoded.PCRs.PCRs))
				}
				for i, pcr := range tc.pcrSel.PCRs {
					if decoded.PCRs.PCRs[i] != pcr {
						t.Fatalf("PCR index mismatch at position %d: expected %d, got %d",
							i, pcr, decoded.PCRs.PCRs[i])
					}
				}
			}

			// Test encryption
			wrappedFileKey, sessionKey, err := EncryptFileKey(tc.filekey, recipient.Pubkey)
			if err != nil {
				t.Fatalf("Failed to encrypt file key: %v", err)
			}

			// Test decryption
			unwrappedFileKey, err := DecryptFileKeyTPM(tpm, decoded, sessionKey, wrappedFileKey, nil)

			if tc.shouldWork {
				if err != nil {
					t.Fatalf("Expected decryption to work but got error: %v", err)
				}
				if !bytes.Equal(tc.filekey, unwrappedFileKey) {
					t.Fatalf("File keys don't match")
				}
			} else {
				if err == nil {
					t.Fatalf("Expected decryption to fail but it succeeded")
				}
			}

			fmt.Printf("✓ %s: %s\n", tc.name, tc.desc)
		})
	}
}

func TestPCRMismatch(t *testing.T) {
	tmp, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	// Create identity bound to PCR 16
	pcrSel := &PCRSelection{
		PCRs: []int{16},
	}

	identity, recipient, err := CreateIdentity(tpm, nil, pcrSel)
	if err != nil {
		t.Fatalf("Failed to create identity: %v", err)
	}

	filekey := []byte("test filekey")

	// Encrypt file key
	wrappedFileKey, sessionKey, err := EncryptFileKey(filekey, recipient.Pubkey)
	if err != nil {
		t.Fatalf("Failed to encrypt file key: %v", err)
	}

	// First decryption should work (PCRs haven't changed)
	_, err = DecryptFileKeyTPM(tpm, identity, sessionKey, wrappedFileKey, nil)
	if err != nil {
		t.Fatalf("Initial decryption should work: %v", err)
	}

	// Extend PCR 16 to change its value
	extendCmd := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(16),
			Auth:   tpm2.PasswordAuth(nil),
		},
		Digests: tpm2.TPMLDigestValues{
			Digests: []tpm2.TPMTHA{
				{
					HashAlg: tpm2.TPMAlgSHA256,
					Digest:  make([]byte, 32), // Zero digest for test
				},
			},
		},
	}

	_, err = extendCmd.Execute(tpm)
	if err != nil {
		t.Fatalf("Failed to extend PCR: %v", err)
	}

	// Now decryption should fail because PCR value has changed
	_, err = DecryptFileKeyTPM(tpm, identity, sessionKey, wrappedFileKey, nil)
	if err == nil {
		t.Fatalf("Decryption should fail after PCR change, but it succeeded")
	}

	fmt.Printf("✓ PCR mismatch correctly prevented decryption: %v\n", err)
}
