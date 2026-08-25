package vote

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestEncryptedVote_Verify(t *testing.T) {
	// Generate Election Key (RSA)
	electionPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate election key: %v", err)
	}

	// Generate Voter Key (Ed25519)
	voterPub, voterPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("failed to generate voter key: %v", err)
	}

	choice := []byte("Candidate A")
	vote, err := CreateEncryptedVote(choice, &electionPriv.PublicKey, voterPriv)
	if err != nil {
		t.Fatalf("failed to create vote: %v", err)
	}

	if !vote.Verify() {
		t.Error("expected valid signature to verify successfully")
	}

	// Test forgery / tampering
	tamperedVote := &EncryptedVote{
		Ciphertext: []byte("tampered data"),
		Signature:  vote.Signature,
		PublicKey:  voterPub,
	}

	if tamperedVote.Verify() {
		t.Error("expected tampered vote signature verification to fail")
	}

	// Test wrong public key
	wrongPub, _, _ := ed25519.GenerateKey(nil)
	wrongKeyVote := &EncryptedVote{
		Ciphertext: vote.Ciphertext,
		Signature:  vote.Signature,
		PublicKey:  wrongPub,
	}
	
	if wrongKeyVote.Verify() {
		t.Error("expected verification to fail with wrong public key")
	}
}
