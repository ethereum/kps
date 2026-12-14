package pq

import (
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/kem/xwing"

	kps "github.com/ethereum/kps/libs/go"
)

// seedPEMType is the PEM block that holds the X-Wing seed alongside the
// combined PRIVATE KEY + CERTIFICATE PEM of kps.Identity. Both pion and
// crypto/tls skip blocks of unknown type, so the file still loads as a plain
// kps identity.
const seedPEMType = "KPS PQ XWING SEED"

// Identity is a kps identity whose certificate commits to a static X-Wing key:
// its Subject and Issuer are one CN holding CommitmentCN(Record()).
type Identity struct {
	KPS *kps.Identity

	seed    []byte // 32-byte X-Wing seed; also the X-Wing private key
	record  []byte // identity_record = 0x01 || X-Wing public key
	certDER []byte
}

// GenerateIdentity makes a fresh X-Wing seed (independent of the ECDSA key)
// and a certificate committing to it.
func GenerateIdentity() (*Identity, error) {
	seed := make([]byte, xwing.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return identityFromSeed(seed)
}

func identityFromSeed(seed []byte) (*Identity, error) {
	_, pub := xwing.DeriveKeyPairPacked(seed)
	record := identityRecord(pub)
	id, err := kps.GenerateIdentityWithCN(CommitmentCN(record))
	if err != nil {
		return nil, err
	}
	return newIdentity(id, seed)
}

// NewIdentity pairs a kps identity with the X-Wing seed its certificate
// commits to, for callers that persist the two themselves. It fails if the
// certificate's CN is not the commitment to the seed's public key.
func NewIdentity(id *kps.Identity, seed []byte) (*Identity, error) {
	return newIdentity(id, seed)
}

// Seed returns the 32-byte X-Wing seed (the static private key).
func (i *Identity) Seed() []byte { return append([]byte(nil), i.seed...) }

func newIdentity(id *kps.Identity, seed []byte) (*Identity, error) {
	if len(seed) != xwing.SeedSize {
		return nil, fmt.Errorf("kps pq: X-Wing seed is %d bytes, want %d", len(seed), xwing.SeedSize)
	}
	_, pub := xwing.DeriveKeyPairPacked(seed)
	record := identityRecord(pub)
	certDER, err := certDERFromIdentity(id)
	if err != nil {
		return nil, err
	}
	cn, err := certCommitmentCN(certDER)
	if err != nil {
		return nil, fmt.Errorf("kps pq: identity certificate: %w", err)
	}
	if cn != CommitmentCN(record) {
		return nil, errors.New("kps pq: identity certificate does not commit to the X-Wing key")
	}
	return &Identity{KPS: id, seed: append([]byte(nil), seed...), record: record, certDER: certDER}, nil
}

func certDERFromIdentity(id *kps.Identity) ([]byte, error) {
	pemStr, err := id.PEM()
	if err != nil {
		return nil, err
	}
	rest := []byte(pemStr)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("kps pq: identity has no certificate")
		}
		if b.Type == "CERTIFICATE" {
			return b.Bytes, nil
		}
	}
}

// Record returns the identity record (0x01 || X-Wing public key).
func (i *Identity) Record() []byte { return append([]byte(nil), i.record...) }

// Certhash returns the certhash clients pin.
func (i *Identity) Certhash() string { return i.KPS.Certhash }

// PEM returns the combined PRIVATE KEY + CERTIFICATE PEM plus the X-Wing seed
// block. Round-trips through IdentityFromPEM.
func (i *Identity) PEM() (string, error) {
	base, err := i.KPS.PEM()
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(base, "\n") {
		base += "\n"
	}
	return base + string(pem.EncodeToMemory(&pem.Block{Type: seedPEMType, Bytes: i.seed})), nil
}

// IdentityFromPEM parses the PEM produced by (*Identity).PEM.
func IdentityFromPEM(pemStr string) (*Identity, error) {
	var seed []byte
	rest := []byte(pemStr)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == seedPEMType {
			if seed != nil {
				return nil, errors.New("kps pq: more than one X-Wing seed block")
			}
			seed = b.Bytes
		}
	}
	if seed == nil {
		return nil, errors.New("kps pq: no X-Wing seed block")
	}
	id, err := kps.IdentityFromPEM(pemStr)
	if err != nil {
		return nil, err
	}
	return newIdentity(id, seed)
}

// LoadOrCreateIdentity reads path if it exists, otherwise generates a new
// identity and writes it there (mode 0600).
func LoadOrCreateIdentity(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return IdentityFromPEM(string(data))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	id, err := GenerateIdentity()
	if err != nil {
		return nil, err
	}
	s, err := id.PEM()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		return nil, err
	}
	return id, nil
}
