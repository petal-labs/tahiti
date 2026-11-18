package lifecycle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/graph"
	"github.com/petal-labs/petalflow/runtime"
	tahiti "github.com/petal-labs/tahiti/protocol/go/client"
)

// Release defaults: the whole release phase is bounded, and each claim is
// tried a few times before its lease expiry becomes the backstop.
const (
	DefaultReleaseTimeout  = 30 * time.Second
	DefaultReleaseAttempts = 3
)

// Claim is one acquire node of a graph: the sandbox it claims.
type Claim struct {
	NodeID    string
	SandboxID string
}

// Check validates a graph's lifecycle nodes and returns its claims. Every
// release node must name an acquire node of the same graph, and is bound to
// that node's configured sandbox; a graph that fails runs nothing.
func Check(g graph.Graph) ([]Claim, error) {
	acquires := map[string]*AcquireNode{}
	var claims []Claim
	for _, node := range g.Nodes() {
		if acquire, ok := node.(*AcquireNode); ok {
			acquires[acquire.ID()] = acquire
			claims = append(claims, Claim{NodeID: acquire.ID(), SandboxID: acquire.config.SandboxID})
		}
	}
	for _, node := range g.Nodes() {
		release, ok := node.(*ReleaseNode)
		if !ok {
			continue
		}
		acquire, found := acquires[release.config.Acquire]
		if !found {
			return nil, fmt.Errorf("release node %s names no acquire node of this graph", release.ID())
		}
		sandboxID := acquire.config.SandboxID
		release.sandboxID.Store(&sandboxID)
	}
	return claims, nil
}

// Guard runs a graph and then releases every claim the graph can make, on
// every terminal path: success, error, cancellation, and a panic, which is
// re-raised after the release. Release uses a context that the run's
// cancellation does not reach, bounded by ReleaseTimeout.
//
// A claim the run never made, or already released, is released again
// harmlessly: release is idempotent in the protocol. A process that crashes
// before the Guard returns leaves claims whose leases expire; Resume or
// Sweep for that run ID releases them sooner.
type Guard struct {
	Sandboxes       Sandboxes
	ReleaseTimeout  time.Duration
	ReleaseAttempts int
}

// Run starts a new run. When opts.RunID is empty the Guard chooses one, so
// that the claim keys are known before any node runs.
func (g Guard) Run(ctx context.Context, rt runtime.Runtime, gr graph.Graph, env *core.Envelope, opts runtime.RunOptions) (*core.Envelope, error) {
	if opts.RunID == "" {
		id, err := newRunID()
		if err != nil {
			return nil, err
		}
		opts.RunID = id
	}
	correlate(&opts)
	return g.guard(ctx, gr, opts.RunID, opts.EventHandler, func() (*core.Envelope, error) {
		return rt.Run(ctx, gr, env, opts)
	})
}

// Resume continues a durable run and then releases its claims.
func (g Guard) Resume(ctx context.Context, rt runtime.Runtime, gr graph.Graph, runID string, opts runtime.RunOptions) (*core.Envelope, error) {
	opts.RunID = runID
	correlate(&opts)
	return g.guard(ctx, gr, runID, opts.EventHandler, func() (*core.Envelope, error) {
		return rt.Resume(ctx, gr, runID, opts)
	})
}

// Sweep releases the claims of a run that will not continue, such as one
// abandoned by a crashed worker.
func (g Guard) Sweep(ctx context.Context, gr graph.Graph, runID string, events runtime.EventHandler) error {
	claims, err := Check(gr)
	if err != nil {
		return err
	}
	return g.release(ctx, claims, runID, events)
}

func (g Guard) guard(ctx context.Context, gr graph.Graph, runID string, events runtime.EventHandler, run func() (*core.Envelope, error)) (result *core.Envelope, err error) {
	if g.Sandboxes == nil || runID == "" {
		return nil, errors.New("a sandbox Guard needs a Tahiti client and a run ID")
	}
	claims, err := Check(gr)
	if err != nil {
		return nil, err
	}
	defer func() {
		recovered := recover()
		releaseErr := g.release(ctx, claims, runID, events)
		if recovered != nil {
			panic(recovered)
		}
		err = errors.Join(err, releaseErr)
	}()
	return run()
}

func (g Guard) release(ctx context.Context, claims []Claim, runID string, events runtime.EventHandler) error {
	timeout := g.ReleaseTimeout
	if timeout <= 0 {
		timeout = DefaultReleaseTimeout
	}
	attempts := g.ReleaseAttempts
	if attempts <= 0 {
		attempts = DefaultReleaseAttempts
	}
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	var errs []error
	for _, claim := range claims {
		status, err := g.releaseOne(releaseCtx, claim, runID, attempts)
		if err != nil {
			errs = append(errs, fmt.Errorf("release sandbox claim of %s: %w", claim.NodeID, err))
			notify(events, failed(EventReleaseFailed, runID, claim.NodeID, AcquireType, claim.SandboxID, err).
				WithPayload("source", "guard"))
			continue
		}
		notify(events, lifecycleEvent(EventReleased, runID, claim.NodeID, AcquireType, status).
			WithPayload("source", "guard"))
	}
	return errors.Join(errs...)
}

// releaseOne retries only failures that may be transient.
func (g Guard) releaseOne(ctx context.Context, claim Claim, runID string, attempts int) (tahiti.SandboxStatus, error) {
	key := ClaimKey(runID, claim.NodeID)
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		var status tahiti.SandboxStatus
		status, err = g.Sandboxes.ReleaseSandbox(ctx, key, claim.SandboxID)
		if err == nil && status.State != tahiti.SandboxStopped {
			err = fmt.Errorf("sandbox is %s", status.State)
		}
		if err == nil {
			return status, nil
		}
		if !retryable(err) || attempt == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
		}
	}
	return tahiti.SandboxStatus{}, err
}

func retryable(err error) bool {
	var failure *tahiti.Error
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.Kind {
	case tahiti.KindTransport, tahiti.KindTimeout:
		return true
	case tahiti.KindServer:
		return failure.Status >= 500
	}
	return false
}

// correlate stamps the run ID on Tahiti events emitted without one, such as
// the computer tool's audit events: PetalFlow tools do not see their run.
// It wraps, rather than replaces, any decorator the caller set.
func correlate(opts *runtime.RunOptions) {
	runID, previous := opts.RunID, opts.EventEmitterDecorator
	opts.EventEmitterDecorator = func(next runtime.EventEmitter) runtime.EventEmitter {
		if previous != nil {
			next = previous(next)
		}
		return func(event runtime.Event) {
			if event.RunID == "" && strings.HasPrefix(string(event.Kind), "tahiti.") {
				event.RunID = runID
			}
			next(event)
		}
	}
}

func notify(events runtime.EventHandler, event runtime.Event) {
	if events != nil {
		events(event)
	}
}

func newRunID() (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", errors.New("cannot generate a run ID")
	}
	return "run-" + hex.EncodeToString(random), nil
}
