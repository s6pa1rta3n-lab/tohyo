package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/CaravanaCloud/tohyo/pkg/vote"
)

func TestServer_RegisterVoteHandler(t *testing.T) {
	srv := NewServer()

	// Keys for genuine test fixtures
	electionPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, voterPriv, _ := ed25519.GenerateKey(nil)

	// Valid Vote
	v, err := vote.CreateEncryptedVote([]byte("Candidate C"), &electionPriv.PublicKey, voterPriv)
	if err != nil {
		t.Fatalf("failed to create valid vote: %v", err)
	}

	body, _ := json.Marshal(v)
	req := httptest.NewRequest(http.MethodPost, "/vote", bytes.NewReader(body))
	w := httptest.NewRecorder()

	srv.RegisterVoteHandler(w, req)

	if w.Code != http.StatusCreated {
		t.Errorf("expected status %d, got %d", http.StatusCreated, w.Code)
	}

	// Verify ledger updated
	if srv.Ledger.Count() != 2 {
		t.Errorf("expected ledger size 2, got %d", srv.Ledger.Count())
	}

	// Test Invalid Vote (Forged Signature)
	tamperedVote := *v
	tamperedVote.Signature = make([]byte, ed25519.SignatureSize) // empty signature
	bodyInvalid, _ := json.Marshal(tamperedVote)
	
	reqInvalid := httptest.NewRequest(http.MethodPost, "/vote", bytes.NewReader(bodyInvalid))
	wInvalid := httptest.NewRecorder()

	srv.RegisterVoteHandler(wInvalid, reqInvalid)

	if wInvalid.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d for invalid vote, got %d", http.StatusUnauthorized, wInvalid.Code)
	}

	// Method Not Allowed
	reqGet := httptest.NewRequest(http.MethodGet, "/vote", nil)
	wGet := httptest.NewRecorder()
	srv.RegisterVoteHandler(wGet, reqGet)

	if wGet.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected status %d for GET, got %d", http.StatusMethodNotAllowed, wGet.Code)
	}
}
