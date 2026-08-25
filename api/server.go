package api

import (
	"encoding/json"
	"net/http"

	"github.com/CaravanaCloud/tohyo/pkg/ledger"
	"github.com/CaravanaCloud/tohyo/pkg/vote"
)

// Server encapsulates the HTTP API and the blockchain ledger
type Server struct {
	Ledger *ledger.Ledger
}

// NewServer initializes a new Server
func NewServer() *Server {
	return &Server{
		Ledger: ledger.NewLedger(),
	}
}

// RegisterVoteHandler handles POST /vote requests to register a reliable vote
func (s *Server) RegisterVoteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	var v vote.EncryptedVote
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
		http.Error(w, `{"error":"Bad request: invalid JSON"}`, http.StatusBadRequest)
		return
	}

	if err := s.Ledger.RecordVote(&v); err != nil {
		// e.g. invalid signature
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	w.Write([]byte(`{"status":"vote registered securely"}`))
}
