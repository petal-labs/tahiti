package computer

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/petal-labs/petalflow/nodes"
	"github.com/petal-labs/petalflow/runtime"
)

// Approval failures.
var (
	// ErrApprovalNotGranted means no operator approved this approval ID for
	// this action, or for these arguments.
	ErrApprovalNotGranted = errors.New("approval not granted for this request")
	// ErrApprovalReplayed means the approval was already used.
	ErrApprovalReplayed = errors.New("approval already used")
)

// ApprovalStore holds the approvals operators granted. A PetalFlow grant
// names only a tool and an approval ID, so the store is what binds it:
// Claim succeeds once, and only for an approval recorded for this exact
// reference ("computer.exec") and, when one was recorded, this exact
// request digest. A deployment that resumes runs across workers supplies a
// durable store backed by its approval records.
type ApprovalStore interface {
	Claim(ctx context.Context, approvalID, reference, requestDigest string) error
}

type approval struct {
	reference string
	digest    string
	used      bool
}

// MemoryApprovals is a bounded in-process ApprovalStore. When full it
// refuses new approvals rather than forgetting used ones, which would let
// them be recorded and used again.
type MemoryApprovals struct {
	mu        sync.Mutex
	limit     int
	approvals map[string]*approval
}

// NewMemoryApprovals creates a store holding at most limit approvals.
func NewMemoryApprovals(limit int) *MemoryApprovals {
	return &MemoryApprovals{limit: limit, approvals: map[string]*approval{}}
}

// Record stores an operator's approval of approvalID for reference, and
// for requestDigest (see RequestDigest) when the approver saw the
// arguments; an empty digest approves any arguments for one use.
func (m *MemoryApprovals) Record(approvalID, reference, requestDigest string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if approvalID == "" || !strings.HasPrefix(reference, ToolName+".") {
		return errors.New("an approval needs an ID and a computer reference")
	}
	if _, seen := m.approvals[approvalID]; seen {
		return errors.New("approval ID already recorded")
	}
	if len(m.approvals) >= m.limit {
		return errors.New("approval store is full")
	}
	m.approvals[approvalID] = &approval{reference: reference, digest: requestDigest}
	return nil
}

// Claim implements ApprovalStore.
func (m *MemoryApprovals) Claim(_ context.Context, approvalID, reference, requestDigest string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	recorded, found := m.approvals[approvalID]
	switch {
	case !found || recorded.reference != reference:
		return ErrApprovalNotGranted
	case recorded.used:
		return ErrApprovalReplayed
	case recorded.digest != "" && recorded.digest != requestDigest:
		return ErrApprovalNotGranted
	}
	recorded.used = true
	return nil
}

// RecordApprovals wraps PetalFlow's tool-approval handler: when an operator
// approves a computer request, its approval ID is recorded for the exact
// reference it was requested for. Install the result with
// runtime.ContextWithToolApprovalHandler.
func RecordApprovals(handler runtime.ToolApprovalHandler, store *MemoryApprovals) runtime.ToolApprovalHandler {
	return func(ctx context.Context, request any) (any, error) {
		response, err := handler(ctx, request)
		if err != nil {
			return response, err
		}
		asked, isRequest := request.(*nodes.ToolApprovalRequest)
		decided, isResponse := response.(*nodes.ToolApprovalResponse)
		if !isRequest || !isResponse || !decided.Approved() || !strings.HasPrefix(asked.Reference, ToolName+".") {
			return response, nil
		}
		if err := store.Record(asked.ID, asked.Reference, ""); err != nil {
			return nil, err
		}
		return response, nil
	}
}
