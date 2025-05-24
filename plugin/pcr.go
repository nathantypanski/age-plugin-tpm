// plugin/pcr.go
package plugin

import (
	"crypto"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// CreatePCRPolicy creates a policy digest for PCR values
func CreatePCRPolicy(tpm transport.TPMCloser, pcrs *PCRSelection) ([]byte, error) {
	if pcrs == nil || len(pcrs.PCRs) == 0 {
		return nil, nil
	}

	// Start a trial session to calculate policy
	sess, err := tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		SessionType: tpm2.TPMSETrial,
		Symmetric: tpm2.TPMTSymDef{
			Algorithm: tpm2.TPMAlgNull,
		},
		AuthHash: pcrs.Hash,
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("failed to start trial session: %v", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: sess.SessionHandle}
		flush.Execute(tpm)
	}()

	// Build PCR selection
	pcrSelection := make([]byte, 3) // 3 bytes = 24 PCRs
	for _, pcr := range pcrs.PCRs {
		if pcr >= 0 && pcr < 24 {
			byteIdx := pcr / 8
			bitIdx := uint(pcr % 8)
			pcrSelection[byteIdx] |= 1 << bitIdx
		}
	}

	pcrSel := tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      pcrs.Hash,
				PCRSelect: pcrSelection,
			},
		},
	}

	// Read current PCR values
	pcrRead := tpm2.PCRRead{
		PCRSelectionIn: pcrSel,
	}
	pcrReadRsp, err := pcrRead.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("failed to read PCRs: %v", err)
	}

	// Create PCR digest
	var h crypto.Hash
	switch pcrs.Hash {
	case tpm2.TPMAlgSHA256:
		h = crypto.SHA256
	case tpm2.TPMAlgSHA1:
		h = crypto.SHA1
	default:
		return nil, fmt.Errorf("unsupported hash algorithm: %v", pcrs.Hash)
	}
	
	hasher := h.New()
	for _, digest := range pcrReadRsp.PCRValues.Digests {
		hasher.Write(digest.Buffer)
	}
	pcrDigest := hasher.Sum(nil)

	// Apply PCR policy
	policyPCR := tpm2.PolicyPCR{
		PolicySession: sess.SessionHandle,
		PcrDigest: tpm2.TPM2BDigest{
			Buffer: pcrDigest,
		},
		Pcrs: pcrSel,
	}
	if _, err := policyPCR.Execute(tpm); err != nil {
		return nil, fmt.Errorf("failed to apply PCR policy: %v", err)
	}

	// Get policy digest
	policyGetDigest := tpm2.PolicyGetDigest{
		PolicySession: sess.SessionHandle,
	}
	policyRsp, err := policyGetDigest.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("failed to get policy digest: %v", err)
	}

	return policyRsp.PolicyDigest.Buffer, nil
}

// CreatePCRSession creates a policy session for PCR validation
func CreatePCRSession(tpm transport.TPMCloser, pcrs *PCRSelection) (tpm2.Session, error) {
	if pcrs == nil || len(pcrs.PCRs) == 0 {
		return nil, nil
	}

	// Start a policy session
	sess, err := tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		SessionType: tpm2.TPMSEPolicy,
		Symmetric: tpm2.TPMTSymDef{
			Algorithm: tpm2.TPMAlgNull,
		},
		AuthHash: pcrs.Hash,
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("failed to start policy session: %v", err)
	}

	// Build PCR selection
	pcrSelection := make([]byte, 3) // 3 bytes = 24 PCRs
	for _, pcr := range pcrs.PCRs {
		if pcr >= 0 && pcr < 24 {
			byteIdx := pcr / 8
			bitIdx := uint(pcr % 8)
			pcrSelection[byteIdx] |= 1 << bitIdx
		}
	}

	pcrSel := tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      pcrs.Hash,
				PCRSelect: pcrSelection,
			},
		},
	}

	// Apply PCR policy (with current values)
	policyPCR := tpm2.PolicyPCR{
		PolicySession: sess.SessionHandle,
		PcrDigest:     tpm2.TPM2BDigest{}, // Empty means use current values
		Pcrs:          pcrSel,
	}
	if _, err := policyPCR.Execute(tpm); err != nil {
		flush := tpm2.FlushContext{FlushHandle: sess.SessionHandle}
		flush.Execute(tpm)
		return nil, fmt.Errorf("failed to apply PCR policy: %v", err)
	}

	// Create a policy session interface
	return &pcrPolicySession{
		handle: sess.SessionHandle,
		tpm:    tpm,
	}, nil
}

// pcrPolicySession implements the Session interface for PCR policy sessions
type pcrPolicySession struct {
	handle tpm2.TPMHandle
	tpm    transport.TPMCloser
}

func (s *pcrPolicySession) Handle() tpm2.TPMHandle {
	return s.handle
}

func (s *pcrPolicySession) NonceTPM() tpm2.TPM2BNonce {
	// For policy sessions, we typically don't need the TPM nonce
	return tpm2.TPM2BNonce{}
}

func (s *pcrPolicySession) IsAudit() bool {
	return false
}

func (s *pcrPolicySession) IsEncryption() bool {
	return false
}
