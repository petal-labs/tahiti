package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/runtime"
	tahiti "github.com/petal-labs/tahiti/protocol/go/client"
)

// AcquireNode claims a sandbox for the run. The claim's idempotency key is
// ClaimKey(run ID, node ID), so a retry of this node, or of the whole run,
// returns the same sandbox rather than a second one.
type AcquireNode struct {
	core.BaseNode
	config    AcquireConfig
	sandboxes Sandboxes
}

// NewAcquireNode creates an acquire node.
func NewAcquireNode(id string, config AcquireConfig, sandboxes Sandboxes) *AcquireNode {
	config.Scopes = append([]string{}, config.Scopes...)
	return &AcquireNode{BaseNode: core.NewBaseNode(id, AcquireType), config: config, sandboxes: sandboxes}
}

// Config returns the node's configuration.
func (n *AcquireNode) Config() AcquireConfig {
	config := n.config
	config.Scopes = append([]string{}, config.Scopes...)
	return config
}

// Replayable is false: acquiring has an external side effect.
func (n *AcquireNode) Replayable() bool { return false }

// Run claims the configured sandbox and records its ID and state under the
// node ID. Envelope variables are never read: the request comes from the
// graph definition alone.
func (n *AcquireNode) Run(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
	runID := env.Trace.RunID
	if runID == "" {
		return nil, ErrNoRun
	}
	spec := tahiti.SandboxSpec{
		Version:   tahiti.ProtocolVersion{Major: tahiti.ProtocolMajor, Minor: tahiti.ProtocolMinor},
		SandboxId: n.config.SandboxID,
		Image:     n.config.Image,
		Scopes:    append([]string{}, n.config.Scopes...),
	}
	status, err := n.sandboxes.CreateSandbox(ctx, ClaimKey(runID, n.ID()), spec)
	if err == nil && status.SandboxId != n.config.SandboxID {
		err = errors.New("tahiti returned a different sandbox")
	}
	if err == nil && status.State != tahiti.SandboxPending && status.State != tahiti.SandboxReady {
		err = fmt.Errorf("sandbox is %s", status.State)
	}
	if err != nil {
		emit(ctx, failed(EventAcquireFailed, runID, n.ID(), n.Kind(), n.config.SandboxID, err))
		return nil, fmt.Errorf("tahiti sandbox acquire %s: %w", n.ID(), err)
	}
	env.SetVar(n.ID(), map[string]any{"sandbox_id": status.SandboxId, "state": string(status.State)})
	emit(ctx, lifecycleEvent(EventAcquired, runID, n.ID(), n.Kind(), status))
	return env, nil
}

// ReleaseNode releases the claim of the named acquire node in the same run.
// Release is idempotent, and the Guard releases every claim again after the
// run, so this node only makes the release happen at a chosen point.
type ReleaseNode struct {
	core.BaseNode
	config    ReleaseConfig
	sandboxes Sandboxes
	// sandboxID is the acquire node's configured sandbox, bound by Check.
	sandboxID atomic.Pointer[string]
}

// NewReleaseNode creates a release node.
func NewReleaseNode(id string, config ReleaseConfig, sandboxes Sandboxes) *ReleaseNode {
	return &ReleaseNode{BaseNode: core.NewBaseNode(id, ReleaseType), config: config, sandboxes: sandboxes}
}

// Config returns the node's configuration.
func (n *ReleaseNode) Config() ReleaseConfig { return n.config }

// Replayable is false: releasing has an external side effect.
func (n *ReleaseNode) Replayable() bool { return false }

// Run releases the acquire node's claim. The sandbox ID comes from the
// acquire node's configuration, bound when the graph is checked, never from
// the envelope.
func (n *ReleaseNode) Run(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
	runID := env.Trace.RunID
	if runID == "" {
		return nil, ErrNoRun
	}
	bound := n.sandboxID.Load()
	if bound == nil {
		return nil, fmt.Errorf("tahiti sandbox release %s: the graph was not checked by a Guard", n.ID())
	}
	sandboxID := *bound
	status, err := n.sandboxes.ReleaseSandbox(ctx, ClaimKey(runID, n.config.Acquire), sandboxID)
	if err == nil && status.State != tahiti.SandboxStopped {
		err = fmt.Errorf("sandbox is %s", status.State)
	}
	if err != nil {
		emit(ctx, failed(EventReleaseFailed, runID, n.ID(), n.Kind(), sandboxID, err))
		return nil, fmt.Errorf("tahiti sandbox release %s: %w", n.ID(), err)
	}
	env.SetVar(n.config.Acquire, map[string]any{"sandbox_id": status.SandboxId, "state": string(status.State)})
	emit(ctx, lifecycleEvent(EventReleased, runID, n.ID(), n.Kind(), status))
	return env, nil
}

func emit(ctx context.Context, event runtime.Event) {
	runtime.EmitterFromContext(ctx)(event)
}

func lifecycleEvent(kind, runID, nodeID string, nodeKind core.NodeKind, status tahiti.SandboxStatus) runtime.Event {
	return runtime.NewEvent(runtime.EventKind(kind), runID).
		WithNode(nodeID, nodeKind).
		WithPayload("sandbox_id", status.SandboxId).
		WithPayload("state", string(status.State))
}

// failed describes a failure by its stable kind only, never by error text.
func failed(kind, runID, nodeID string, nodeKind core.NodeKind, sandboxID string, err error) runtime.Event {
	return runtime.NewEvent(runtime.EventKind(kind), runID).
		WithNode(nodeID, nodeKind).
		WithPayload("sandbox_id", sandboxID).
		WithPayload("failure", failureKind(err))
}

func failureKind(err error) string {
	var failure *tahiti.Error
	switch {
	case errors.As(err, &failure):
		return string(failure.Kind)
	case errors.Is(err, context.Canceled):
		return string(tahiti.KindCancelled)
	case errors.Is(err, context.DeadlineExceeded):
		return string(tahiti.KindTimeout)
	}
	return "unexpected_state"
}
