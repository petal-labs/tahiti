package computer

import (
	"context"
	"errors"
	"sync"
)

// ErrApprovalReplayed is returned when an approval ID was already used.
var ErrApprovalReplayed = errors.New("approval already used")

// ApprovalLedger records approvals as they are used. Consume must fail for
// an approval ID it has seen before, whatever the arguments, so one human
// approval authorizes exactly one invocation. A durable deployment supplies
// a ledger backed by the same store as its approvals.
type ApprovalLedger interface {
	Consume(ctx context.Context, approvalID, requestDigest string) error
}

// MemoryLedger is a bounded in-process ledger. When full it refuses new
// approvals rather than forgetting old ones, which would allow replay.
type MemoryLedger struct {
	mu       sync.Mutex
	limit    int
	consumed map[string]string
}

// NewMemoryLedger creates a ledger holding at most limit approvals.
func NewMemoryLedger(limit int) *MemoryLedger {
	return &MemoryLedger{limit: limit, consumed: map[string]string{}}
}

// Consume records approvalID as used for requestDigest.
func (l *MemoryLedger) Consume(_ context.Context, approvalID, requestDigest string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, used := l.consumed[approvalID]; used {
		return ErrApprovalReplayed
	}
	if len(l.consumed) >= l.limit {
		return errors.New("approval ledger is full")
	}
	l.consumed[approvalID] = requestDigest
	return nil
}
