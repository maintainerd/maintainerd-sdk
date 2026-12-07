package authz

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	authv1 "github.com/maintainerd/maintainerd-auth/api/gen/maintainerd/auth/v1"
	"google.golang.org/grpc"
)

type fakeFetcher struct {
	mu    sync.Mutex
	sent  []string // if_none_match of each call
	resps []*authv1.GetMyPolicyBundleResponse
	errs  []error
}

func (f *fakeFetcher) GetMyPolicyBundle(_ context.Context, in *authv1.GetMyPolicyBundleRequest, _ ...grpc.CallOption) (*authv1.GetMyPolicyBundleResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := len(f.sent)
	f.sent = append(f.sent, in.GetIfNoneMatch())
	if i >= len(f.resps) {
		i = len(f.resps) - 1
	}
	return f.resps[i], f.errs[i]
}

func (f *fakeFetcher) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...)
}

func bundleResp(version, etag string) *authv1.GetMyPolicyBundleResponse {
	return &authv1.GetMyPolicyBundleResponse{Bundle: &authv1.ServicePolicyBundle{Service: "core", Version: version}, Etag: etag}
}

var notModified = &authv1.GetMyPolicyBundleResponse{NotModified: true, Etag: "e1"}

// clock is a settable time source for the staleness checks.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestBundleSourceDefaults(t *testing.T) {
	s := NewBundleSource(&fakeFetcher{}, BundleSourceConfig{})
	if s.cfg.Interval != DefaultBundleInterval || s.cfg.MaxStale != DefaultBundleMaxStale {
		t.Fatalf("cfg = %+v", s.cfg)
	}
}

func TestBundleSourceConditionalRefresh(t *testing.T) {
	f := &fakeFetcher{
		resps: []*authv1.GetMyPolicyBundleResponse{bundleResp("v1", "e1"), notModified, bundleResp("v2", "e2")},
		errs:  []error{nil, nil, nil},
	}
	s := NewBundleSource(f, BundleSourceConfig{})
	ctx := context.Background()

	if _, _, err := s.Bundle(); !errors.Is(err, ErrBundleStale) {
		t.Fatalf("before any refresh: err = %v, want ErrBundleStale", err)
	}
	for i := 0; i < 3; i++ {
		if err := s.Refresh(ctx); err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
		if i == 1 { // not_modified keeps v1
			if b, etag, _ := s.Bundle(); b.GetVersion() != "v1" || etag != "e1" {
				t.Fatalf("after not_modified: %v %q", b, etag)
			}
		}
	}
	b, etag, err := s.Bundle()
	if err != nil || b.GetVersion() != "v2" || etag != "e2" {
		t.Fatalf("Bundle = %v %q %v", b, etag, err)
	}
	if got := f.calls(); got[0] != "" || got[1] != "e1" || got[2] != "e1" {
		t.Fatalf("if_none_match sent = %q", got)
	}
}

// A failed refresh keeps the last bundle until MaxStale, then fails closed with
// the refresh error.
func TestBundleSourceStaleFailsClosed(t *testing.T) {
	down := errors.New("unavailable")
	f := &fakeFetcher{resps: []*authv1.GetMyPolicyBundleResponse{bundleResp("v1", "e1"), nil}, errs: []error{nil, down}}
	c := &clock{t: time.Unix(1000, 0)}
	s := NewBundleSource(f, BundleSourceConfig{MaxStale: time.Minute})
	s.now = c.now
	ctx := context.Background()

	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(30 * time.Second)
	if err := s.Refresh(ctx); !errors.Is(err, down) {
		t.Fatalf("refresh err = %v", err)
	}
	if b, _, err := s.Bundle(); err != nil || b.GetVersion() != "v1" {
		t.Fatalf("within MaxStale: %v %v", b, err)
	}
	c.t = c.t.Add(31 * time.Second)
	b, _, err := s.Bundle()
	if b != nil || !errors.Is(err, ErrBundleStale) || !errors.Is(err, down) {
		t.Fatalf("past MaxStale: %v %v, want ErrBundleStale wrapping the refresh error", b, err)
	}
}

func TestBundleSourceRejectsMalformedResponses(t *testing.T) {
	cases := map[string]*authv1.GetMyPolicyBundleResponse{
		"not_modified without an etag sent": notModified,
		"no bundle":                         {Etag: "e1"},
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			s := NewBundleSource(&fakeFetcher{resps: []*authv1.GetMyPolicyBundleResponse{resp}, errs: []error{nil}}, BundleSourceConfig{})
			if err := s.Refresh(context.Background()); err == nil {
				t.Fatal("Refresh = nil error")
			}
			if _, _, err := s.Bundle(); !errors.Is(err, ErrBundleStale) {
				t.Fatalf("Bundle err = %v, want ErrBundleStale", err)
			}
		})
	}
}

func TestBundleSourceRunRefreshesUntilCancelled(t *testing.T) {
	f := &fakeFetcher{resps: []*authv1.GetMyPolicyBundleResponse{bundleResp("v1", "e1"), notModified}, errs: []error{nil, nil}}
	s := NewBundleSource(f, BundleSourceConfig{Interval: time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	deadline := time.After(5 * time.Second)
	for len(f.calls()) < 3 {
		select {
		case <-deadline:
			t.Fatalf("Run made %d refreshes", len(f.calls()))
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	if b, _, err := s.Bundle(); err != nil || b.GetVersion() != "v1" {
		t.Fatalf("Bundle = %v %v", b, err)
	}
}
