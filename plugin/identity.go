// plugin/identity.go
package plugin

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"filippo.io/age/plugin"
	"github.com/google/go-tpm/tpm2"
)

// We need to know if the TPM handle has a pin set
type PINStatus uint8

const (
	NoPIN PINStatus = iota
	HasPIN
)

func (p PINStatus) String() string {
	switch p {
	case NoPIN:
		return "NoPIN"
	case HasPIN:
		return "HasPIN"
	}
	return "Not a PINStatus"
}

// PCRSelection represents which PCRs to bind to
type PCRSelection struct {
	Hash tpm2.TPMAlgID
	PCRs []int
}

type Identity struct {
	Version uint8
	PIN     PINStatus
	Private tpm2.TPM2BPrivate
	Public  tpm2.TPM2BPublic
	PCRs    *PCRSelection // nil means no PCR binding
}

func (i *Identity) Serialize() []any {
	return []interface{}{
		&i.Version,
		&i.PIN,
	}
}

func (i *Identity) Recipient() (*Recipient, error) {
	return NewRecipientFromBytes(i.Public.Bytes())
}

func DecodeIdentity(s string) (*Identity, error) {
	var key Identity
	name, b, err := plugin.ParseIdentity(s)
	if err != nil {
		return nil, err
	}
	if name != PluginName {
		return nil, fmt.Errorf("invalid hrp")
	}
	r := bytes.NewBuffer(b)
	for _, f := range key.Serialize() {
		if err := binary.Read(r, binary.BigEndian, f); err != nil {
			return nil, err
		}
	}

	// Read PCR flag
	var hasPCR uint8
	if err := binary.Read(r, binary.BigEndian, &hasPCR); err == nil && hasPCR == 1 {
		key.PCRs = &PCRSelection{}
		// Read hash algorithm
		if err := binary.Read(r, binary.BigEndian, &key.PCRs.Hash); err != nil {
			return nil, err
		}
		// Read PCR count
		var pcrCount uint8
		if err := binary.Read(r, binary.BigEndian, &pcrCount); err != nil {
			return nil, err
		}
		// Read PCR indices
		key.PCRs.PCRs = make([]int, pcrCount)
		for i := 0; i < int(pcrCount); i++ {
			var pcr uint8
			if err := binary.Read(r, binary.BigEndian, &pcr); err != nil {
				return nil, err
			}
			key.PCRs.PCRs[i] = int(pcr)
		}
	}

	public, err := tpm2.Unmarshal[tpm2.TPM2BPublic](r.Bytes())
	if err != nil {
		return nil, err
	}

	private, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](r.Bytes()[len(public.Bytes())+2:])
	if err != nil {
		return nil, err
	}

	key.Public = *public
	key.Private = *private

	return &key, nil
}

func ParseIdentity(f io.Reader) (*Identity, error) {
	// Same parser as age
	const privateKeySizeLimit = 1 << 24 // 16 MiB
	scanner := bufio.NewScanner(io.LimitReader(f, privateKeySizeLimit))
	var n int
	for scanner.Scan() {
		n++
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		identity, err := DecodeIdentity(line)
		if err != nil {
			return nil, fmt.Errorf("error at line %d: %v", n, err)
		}
		return identity, nil
	}
	return nil, fmt.Errorf("no identites found")
}

func EncodeIdentity(i *Identity) string {
	var b bytes.Buffer
	for _, v := range i.Serialize() {
		binary.Write(&b, binary.BigEndian, v)
	}

	// Write PCR binding info
	if i.PCRs != nil && len(i.PCRs.PCRs) > 0 {
		binary.Write(&b, binary.BigEndian, uint8(1)) // Has PCR
		binary.Write(&b, binary.BigEndian, i.PCRs.Hash)
		binary.Write(&b, binary.BigEndian, uint8(len(i.PCRs.PCRs)))
		for _, pcr := range i.PCRs.PCRs {
			binary.Write(&b, binary.BigEndian, uint8(pcr))
		}
	} else {
		binary.Write(&b, binary.BigEndian, uint8(0)) // No PCR
	}

	var pub []byte
	pub = append(pub, tpm2.Marshal(i.Public)...)
	pub = append(pub, tpm2.Marshal(i.Private)...)
	b.Write(pub)

	return plugin.EncodeIdentity(PluginName, b.Bytes())
}

var (
	marshalTemplate = `
# Created: %s
`
)

func Marshal(i *Identity, w io.Writer) {
	s := fmt.Sprintf(marshalTemplate, time.Now())
	s = strings.TrimSpace(s)
	fmt.Fprintf(w, "%s\n", s)
	if i.PCRs != nil && len(i.PCRs.PCRs) > 0 {
		fmt.Fprintf(w, "# PCRs: %v\n", i.PCRs.PCRs)
	}
}

func MarshalIdentity(i *Identity, recipient *Recipient, w io.Writer) error {
	Marshal(i, w)
	fmt.Fprintf(w, "# Recipient: %s\n", recipient)
	fmt.Fprintf(w, "\n%s\n", EncodeIdentity(i))
	return nil
}
