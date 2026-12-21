package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type fakeBGPSpeaker struct {
	established         bool
	announceErr         error
	announceErrByPrefix map[netip.Prefix]error
	withdrawErr         error
	changed             bool
	announced           []RouteIntent
	withdrawn           []netip.Prefix
	closed              bool
}

func (s *fakeBGPSpeaker) Announce(_ context.Context, route RouteIntent) (bool, error) {
	s.announced = append(s.announced, route)
	if err := s.announceErrByPrefix[route.Prefix.Masked()]; err != nil {
		return s.changed, err
	}
	return s.changed, s.announceErr
}
func (s *fakeBGPSpeaker) Withdraw(_ context.Context, prefix netip.Prefix) (bool, error) {
	s.withdrawn = append(s.withdrawn, prefix.Masked())
	return s.changed, s.withdrawErr
}
func (s *fakeBGPSpeaker) Established() bool { return s.established }
func (s *fakeBGPSpeaker) Close() error {
	s.closed = true
	return nil
}

func bgpTestRoute(prefix, ip string) RouteIntent {
	return RouteIntent{
		IP:         netip.MustParseAddr(ip),
		Prefix:     netip.MustParsePrefix(prefix),
		ResolvedBy: PrefixSourceCymru,
	}
}

func TestBGPBackendEnsureRemembersAndAnnounces(t *testing.T) {
	speaker := &fakeBGPSpeaker{established: true, changed: true}
	backend, err := NewBGPRouteBackend(speaker, true, true, true)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	route := bgpTestRoute("192.0.2.0/24", "192.0.2.10")

	result, err := backend.Ensure(context.Background(), route)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if !result.Changed || !result.Ready {
		t.Fatalf("result = %+v", result)
	}
	if backend.DesiredSize() != 1 || backend.SnapshotSize() != 1 {
		t.Fatalf("desired=%d announced=%d", backend.DesiredSize(), backend.SnapshotSize())
	}
	if len(speaker.announced) != 1 {
		t.Fatalf("announced=%d", len(speaker.announced))
	}
	if !backend.CoversAddress(route.IP) {
		t.Fatal("announced prefix must cover route address")
	}
}

func TestBGPBackendKeepsFailedAnnouncementInMemory(t *testing.T) {
	announceErr := errors.New("session unavailable")
	speaker := &fakeBGPSpeaker{announceErr: announceErr}
	backend, err := NewBGPRouteBackend(speaker, false, true, false)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	route := bgpTestRoute("198.51.100.0/24", "198.51.100.7")

	if _, err := backend.Ensure(context.Background(), route); !errors.Is(err, announceErr) {
		t.Fatalf("ensure error = %v, want %v", err, announceErr)
	}
	if backend.DesiredSize() != 1 {
		t.Fatalf("desired size = %d, want 1", backend.DesiredSize())
	}
	if backend.SnapshotSize() != 0 {
		t.Fatalf("announced size = %d, want 0", backend.SnapshotSize())
	}

	speaker.announceErr = nil
	if err := backend.Reload(context.Background()); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if backend.SnapshotSize() != 1 {
		t.Fatalf("announced size after retry = %d", backend.SnapshotSize())
	}
}

func TestBGPBackendRequireEstablishedControlsReadyAndCoverage(t *testing.T) {
	speaker := &fakeBGPSpeaker{}
	backend, err := NewBGPRouteBackend(speaker, true, true, false)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	route := bgpTestRoute("203.0.113.0/24", "203.0.113.20")

	result, err := backend.Ensure(context.Background(), route)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if result.Ready {
		t.Fatal("peer is not established")
	}
	if backend.CoversAddress(route.IP) {
		t.Fatal("coverage must be false while the required peer is down")
	}

	speaker.established = true
	if !backend.CoversAddress(route.IP) {
		t.Fatal("coverage must become true after the peer is established")
	}
}

func TestBGPBackendReplaceDesiredMirrorsRouteSet(t *testing.T) {
	speaker := &fakeBGPSpeaker{established: true}
	backend, err := NewBGPRouteBackend(speaker, false, true, true)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	stale := bgpTestRoute("192.0.2.0/24", "192.0.2.1")
	if _, err := backend.Ensure(context.Background(), stale); err != nil {
		t.Fatalf("seed stale: %v", err)
	}

	v4 := bgpTestRoute("198.51.100.0/24", "198.51.100.0")
	v6 := bgpTestRoute("2001:db8::/32", "2001:db8::")
	speaker.announced = nil
	if err := backend.ReplaceDesired(context.Background(), []RouteIntent{v4, v6}); err != nil {
		t.Fatalf("replace desired: %v", err)
	}

	if backend.DesiredSize() != 2 || backend.SnapshotSize() != 2 {
		t.Fatalf("desired=%d announced=%d", backend.DesiredSize(), backend.SnapshotSize())
	}
	if len(speaker.announced) != 2 {
		t.Fatalf("reannounced=%d, want 2", len(speaker.announced))
	}
	if len(speaker.withdrawn) != 1 || speaker.withdrawn[0] != stale.Prefix {
		t.Fatalf("withdrawn=%v, want %s", speaker.withdrawn, stale.Prefix)
	}
	if backend.CoversAddress(stale.IP) {
		t.Fatal("stale prefix still covered")
	}
	if !backend.CoversAddress(v4.IP) || !backend.CoversAddress(v6.IP) {
		t.Fatal("replacement prefixes not covered")
	}
}

func TestBGPBackendReplaceDesiredFiltersDisabledFamily(t *testing.T) {
	speaker := &fakeBGPSpeaker{established: true}
	backend, err := NewBGPRouteBackend(speaker, false, true, false)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	v4 := bgpTestRoute("192.0.2.0/24", "192.0.2.0")
	v6 := bgpTestRoute("2001:db8::/32", "2001:db8::")

	if err := backend.ReplaceDesired(context.Background(), []RouteIntent{v4, v6}); err != nil {
		t.Fatalf("replace desired: %v", err)
	}
	if backend.DesiredSize() != 1 || len(speaker.announced) != 1 || speaker.announced[0].Prefix != v4.Prefix {
		t.Fatalf("desired=%d announced=%+v", backend.DesiredSize(), speaker.announced)
	}
}

func TestBGPBackendReloadDoesNotWithdrawStaleRoutesAfterAnnounceFailure(t *testing.T) {
	speaker := &fakeBGPSpeaker{established: true}
	backend, err := NewBGPRouteBackend(speaker, false, true, false)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	stale := bgpTestRoute("192.0.2.0/24", "192.0.2.1")
	if _, err := backend.Ensure(context.Background(), stale); err != nil {
		t.Fatalf("seed stale: %v", err)
	}

	desired := bgpTestRoute("198.51.100.0/24", "198.51.100.1")
	speaker.announced = nil
	speaker.announceErrByPrefix = map[netip.Prefix]error{desired.Prefix: errors.New("announce failed")}
	if err := backend.ReplaceDesired(context.Background(), []RouteIntent{desired}); err == nil {
		t.Fatal("replace desired unexpectedly succeeded")
	}
	if len(speaker.withdrawn) != 0 {
		t.Fatalf("withdrawn=%v, want none", speaker.withdrawn)
	}
	if !backend.CoversAddress(stale.IP) {
		t.Fatal("previously announced route must remain active")
	}
}

func TestNewBGPRouteBackendValidatesDependencies(t *testing.T) {
	speaker := &fakeBGPSpeaker{}
	if _, err := NewBGPRouteBackend(nil, false, true, true); err == nil {
		t.Fatal("nil speaker accepted")
	}
	if _, err := NewBGPRouteBackend(speaker, false, false, false); err == nil {
		t.Fatal("backend without address families accepted")
	}
}

func TestBGPBackendStatusReportsRuntimeState(t *testing.T) {
	speaker := &fakeBGPSpeaker{established: true}
	backend, err := NewBGPRouteBackend(speaker, true, true, false)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	route := bgpTestRoute("192.0.2.0/24", "192.0.2.10")
	if _, err := backend.Ensure(context.Background(), route); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	status := backend.Status()
	if !status.Configured || !status.Established || !status.Ready || !status.RequireEstablished {
		t.Fatalf("status = %+v", status)
	}
	if status.DesiredPrefixes != 1 || status.AnnouncedPrefixes != 1 {
		t.Fatalf("prefix counts = %+v", status)
	}
}

func TestBGPStaticPolicyOwnership(t *testing.T) {
	ctx := context.Background()
	speaker := &fakeBGPSpeaker{established: true}
	backend, err := NewBGPRouteBackend(speaker, false, true, true)
	if err != nil { t.Fatal(err) }
	dynamic := bgpTestRoute("198.51.100.0/24", "198.51.100.1")
	static := bgpTestRoute("192.0.2.0/24", "192.0.2.1")
	v6 := bgpTestRoute("2001:db8::/32", "2001:db8::")
	if err := backend.ReplaceDesired(ctx, []RouteIntent{dynamic}); err != nil { t.Fatal(err) }
	if err := backend.SetStaticDesired(ctx, []RouteIntent{static, v6}); err != nil { t.Fatal(err) }
	if backend.DesiredSize() != 3 || backend.SnapshotSize() != 3 { t.Fatal("missing policy prefixes") }
	n := len(speaker.announced)
	if err := backend.SetStaticDesired(ctx, []RouteIntent{static, v6}); err != nil { t.Fatal(err) }
	if len(speaker.announced) != n { t.Fatal("unchanged static routes replayed") }
	if err := backend.ReplaceDesired(ctx, []RouteIntent{dynamic, static}); err != nil { t.Fatal(err) }
	if len(speaker.withdrawn) != 0 { t.Fatal("DNS reload withdrew static prefix") }
	if len(backend.DesiredRoutes()) != 2 { t.Fatal("static-only prefix leaked into dynamic transfer") }
	if err := backend.SetStaticDesired(ctx, nil); err != nil { t.Fatal(err) }
	if len(speaker.withdrawn) != 1 || speaker.withdrawn[0] != v6.Prefix { t.Fatalf("withdrawn: %v", speaker.withdrawn) }
	if backend.SnapshotSize() != 2 { t.Fatal("shared DNS prefix lost") }
	if err := backend.ReplaceDesired(ctx, []RouteIntent{dynamic}); err != nil { t.Fatal(err) }
	if backend.SnapshotSize() != 1 { t.Fatal("retired shared prefix not withdrawn") }
}

func TestBGPStaticPolicyRetriesAndDisabledFamily(t *testing.T) {
	ctx := context.Background()
	speaker := &fakeBGPSpeaker{announceErr: errors.New("temporary")}
	backend, err := NewBGPRouteBackend(speaker, false, true, false)
	if err != nil { t.Fatal(err) }
	v4 := bgpTestRoute("192.0.2.0/24", "192.0.2.1")
	v6 := bgpTestRoute("2001:db8::/32", "2001:db8::")
	if err := backend.SetStaticDesired(ctx, []RouteIntent{v4, v6}); err == nil { t.Fatal("expected announce error") }
	if backend.DesiredSize() != 1 || backend.SnapshotSize() != 0 { t.Fatal("incorrect failed state") }
	speaker.announceErr = nil
	if err := backend.SetStaticDesired(ctx, []RouteIntent{v4, v6}); err != nil { t.Fatal(err) }
	if backend.SnapshotSize() != 1 { t.Fatal("retry failed") }
	speaker.withdrawErr = errors.New("temporary")
	if err := backend.SetStaticDesired(ctx, nil); err == nil { t.Fatal("expected withdraw error") }
	speaker.withdrawErr = nil
	if err := backend.SetStaticDesired(ctx, nil); err != nil { t.Fatal(err) }
	if backend.SnapshotSize() != 0 { t.Fatal("withdraw retry failed") }
}
