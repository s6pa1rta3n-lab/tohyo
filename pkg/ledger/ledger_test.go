package ledger

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"

	"github.com/CaravanaCloud/tohyo/pkg/vote"
)

func TestLedger_RecordVoteAndIntegrity(t *testing.T) {
	electionPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, voterPriv, _ := ed25519.GenerateKey(nil)

	l := NewLedger()
	if !l.VerifyIntegrity() {
		t.Fatal("expected genesis block integrity to be verified")
	}

	v1, _ := vote.CreateEncryptedVote([]byte("Candidate A"), &electionPriv.PublicKey, voterPriv)
	if err := l.RecordVote(v1); err != nil {
		t.Fatalf("failed to record valid vote: %v", err)
	}

	if l.Count() != 2 {
		t.Fatalf("expected ledger length 2, got %d", l.Count())
	}

	if !l.VerifyIntegrity() {
		t.Fatal("expected integrity check to pass after recording vote")
	}

	// Test tampering
	l.Blocks[1].Data.Signature[0] ^= 0xff // mutate signature slightly
	
	// Wait, if we mutate the signature, VerifyIntegrity shouldn't catch it unless we also check the hash of the vote data again.
	// Actually, VerifyIntegrity checks if the block hash matches the calculated hash. The calculated hash uses data.Hash(), which uses the signature.
	if l.VerifyIntegrity() {
		t.Fatal("expected integrity check to fail after tampering with data")
	}
}

func TestLedger_ThreadSafety(t *testing.T) {
	electionPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, voterPriv, _ := ed25519.GenerateKey(nil)

	v, _ := vote.CreateEncryptedVote([]byte("Candidate B"), &electionPriv.PublicKey, voterPriv)

	l := NewLedger()

	var wg sync.WaitGroup
	workers := 50
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = l.RecordVote(v)
		}()
	}
	wg.Wait()

	// 50 votes + 1 genesis block = 51 blocks
	if l.Count() != workers+1 {
		t.Fatalf("expected %d blocks, got %d", workers+1, l.Count())
	}

	if !l.VerifyIntegrity() {
		t.Fatal("expected ledger to maintain integrity under concurrent writes")
	}
}
