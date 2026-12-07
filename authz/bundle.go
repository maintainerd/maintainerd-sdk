package authz

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"
)

// Bundle refresh defaults. Auth serves the bundle with Cache-Control max-age=30
// (docs/integration/core.md §6).
const (
	DefaultBundleInterval = 30 * time.Second
	DefaultBundleMaxStale = 2 * time.Minute
)

// ErrBundleStale means no bundle was fetched within MaxStale. Treat it as a deny.
var ErrBundleStale = errors.New("authz: policy bundle missing or stale")

// BundleFetcher is the one RPC BundleSource calls. authv1.ServiceServiceClient
// (control.Client.Services) implements it.
type BundleFetcher interface {
	GetMyPolicyBundle(ctx context.Context, in *authv1.GetMyPolicyBundleRequest, opts ...grpc.CallOption) (*authv1.GetMyPolicyBundleResponse, error)
}

// BundleSourceConfig tunes a BundleSource. Zero values take the defaults.
type BundleSourceConfig struct {
	// Interval between refreshes in Run (default DefaultBundleInterval).
	Interval time.Duration
	// MaxStale is how long a bundle is served after the last successful refresh
	// (default DefaultBundleMaxStale). Past it, Bundle fails closed.
	MaxStale time.Duration
}

// BundleSource keeps the caller's own policy bundle (ServiceService/GetMyPolicyBundle)
// for local evaluation. It refreshes conditionally with the last ETag, so an
// unchanged bundle costs a not_modified answer. Call Refresh on the
// iam.policy.updated, iam.service.policy.assigned and iam.service.policy.removed
// events, and Run for the timer. Safe for concurrent use.
type BundleSource struct {
	fetch BundleFetcher
	cfg   BundleSourceConfig
	now   func() time.Time

	mu        sync.Mutex
	bundle    *authv1.ServicePolicyBundle
	etag      string
	fetchedAt time.Time
	lastErr   error
}

// NewBundleSource builds a BundleSource. It fetches nothing until Refresh or Run.
func NewBundleSource(f BundleFetcher, cfg BundleSourceConfig) *BundleSource {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultBundleInterval
	}
	if cfg.MaxStale <= 0 {
		cfg.MaxStale = DefaultBundleMaxStale
	}
	return &BundleSource{fetch: f, cfg: cfg, now: time.Now}
}

// Refresh fetches the bundle once, sending the cached ETag as if_none_match.
func (s *BundleSource) Refresh(ctx context.Context) error {
	s.mu.Lock()
	etag := s.etag
	s.mu.Unlock()

	resp, err := s.fetch.GetMyPolicyBundle(ctx, &authv1.GetMyPolicyBundleRequest{IfNoneMatch: etag})
	if err == nil {
		err = checkBundleResponse(resp, etag)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.lastErr = err
		return err
	}
	if !resp.GetNotModified() {
		s.bundle, s.etag = resp.GetBundle(), resp.GetEtag()
	}
	s.fetchedAt, s.lastErr = s.now(), nil
	return nil
}

func checkBundleResponse(resp *authv1.GetMyPolicyBundleResponse, sentETag string) error {
	switch {
	case resp.GetNotModified() && sentETag == "":
		return errors.New("authz: policy bundle: not_modified without an ETag sent")
	case !resp.GetNotModified() && resp.GetBundle() == nil:
		return errors.New("authz: policy bundle: response carries no bundle")
	}
	return nil
}

// Run refreshes now and then every Interval until ctx ends, and returns ctx's
// error. A failed refresh keeps the previous bundle until MaxStale.
func (s *BundleSource) Run(ctx context.Context) error {
	t := time.NewTicker(s.cfg.Interval)
	defer t.Stop()
	for {
		_ = s.Refresh(ctx) // recorded in lastErr and reported by Bundle once stale
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Bundle returns the current bundle and its ETag, or ErrBundleStale (wrapping the
// last refresh error) when none was fetched within MaxStale.
func (s *BundleSource) Bundle() (*authv1.ServicePolicyBundle, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle == nil || s.now().Sub(s.fetchedAt) > s.cfg.MaxStale {
		if s.lastErr != nil {
			return nil, "", fmt.Errorf("%w: last refresh: %w", ErrBundleStale, s.lastErr)
		}
		return nil, "", ErrBundleStale
	}
	return s.bundle, s.etag, nil
}
