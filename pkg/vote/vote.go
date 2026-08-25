package vote

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// EncryptedVote represents a vote that is confidential (encrypted payload),
// verifiable (signed by voter), and ready to be made immutable (added to ledger).
type EncryptedVote struct {
	Ciphertext []byte            `json:"ciphertext"` // Encrypted vote choice
	Signature  []byte            `json:"signature"`  // Voter's signature over Ciphertext
	PublicKey  ed25519.PublicKey `json:"public_key"` // Voter's public key
}

// Verify checks the cryptographic signature of the EncryptedVote.
func (ev *EncryptedVote) Verify() bool {
	if len(ev.PublicKey) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ev.PublicKey, ev.Ciphertext, ev.Signature)
}

// Hash returns a SHA-256 hash of the signature, useful for block chaining.
func (ev *EncryptedVote) Hash() []byte {
	h := sha256.Sum256(ev.Signature)
	return h[:]
}

// CreateEncryptedVote is a helper function typically used by clients to generate a valid vote.
// It encrypts the choice with the election's RSA public key and signs it with the voter's Ed25519 private key.
func CreateEncryptedVote(choice []byte, electionKey *rsa.PublicKey, voterPriv ed25519.PrivateKey) (*EncryptedVote, error) {
	// Encrypt the choice for confidentiality
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, electionKey, choice, nil)
	if err != nil {
		return nil, err
	}

	// Sign the ciphertext for verifiability
	signature := ed25519.Sign(voterPriv, ciphertext)

	// We can safely derive public key from private key
	pub := voterPriv.Public().(ed25519.PublicKey)

	return &EncryptedVote{
		Ciphertext: ciphertext,
		Signature:  signature,
		PublicKey:  pub,
	}, nil
}
