package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"

	"github.com/CaravanaCloud/tohyo/pkg/vote"
)

// Block represents a single immutable record in the ledger
type Block struct {
	Index        int                 `json:"index"`
	PreviousHash string              `json:"previous_hash"`
	Data         *vote.EncryptedVote `json:"data"`
	Hash         string              `json:"hash"`
}

// Ledger is a thread-safe, append-only cryptographically chained ledger
type Ledger struct {
	mu     sync.RWMutex
	Blocks []Block
}

// NewLedger initializes a ledger with a genesis block
func NewLedger() *Ledger {
	l := &Ledger{}
	genesis := Block{
		Index:        0,
		PreviousHash: "",
		Data:         nil,
	}
	genesis.Hash = calculateHash(genesis.Index, genesis.PreviousHash, genesis.Data)
	l.Blocks = append(l.Blocks, genesis)
	return l
}

// RecordVote appends a new vote to the ledger securely
func (l *Ledger) RecordVote(v *vote.EncryptedVote) error {
	if v == nil {
		return errors.New("vote cannot be nil")
	}

	if !v.Verify() {
		return errors.New("invalid signature: vote is not verifiable")
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	prevBlock := l.Blocks[len(l.Blocks)-1]
	newIndex := prevBlock.Index + 1

	newBlock := Block{
		Index:        newIndex,
		PreviousHash: prevBlock.Hash,
		Data:         v,
	}
	newBlock.Hash = calculateHash(newBlock.Index, newBlock.PreviousHash, newBlock.Data)

	l.Blocks = append(l.Blocks, newBlock)
	return nil
}

// VerifyIntegrity checks the entire chain for any tampering
func (l *Ledger) VerifyIntegrity() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if len(l.Blocks) == 0 {
		return false
	}

	for i := 1; i < len(l.Blocks); i++ {
		prevBlock := l.Blocks[i-1]
		currBlock := l.Blocks[i]

		if currBlock.PreviousHash != prevBlock.Hash {
			return false
		}

		expectedHash := calculateHash(currBlock.Index, currBlock.PreviousHash, currBlock.Data)
		if currBlock.Hash != expectedHash {
			return false
		}
	}
	return true
}

func calculateHash(index int, prevHash string, data *vote.EncryptedVote) string {
	h := sha256.New()
	
	// Write index (simple conversion to byte array for hashing)
	var idxBytes [8]byte
	for i := 0; i < 8; i++ {
		idxBytes[i] = byte(index >> (i * 8))
	}
	h.Write(idxBytes[:])
	
	h.Write([]byte(prevHash))
	
	if data != nil {
		h.Write(data.Hash())
	}
	
	return hex.EncodeToString(h.Sum(nil))
}

// Count returns the number of blocks (including genesis block)
func (l *Ledger) Count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.Blocks)
}
