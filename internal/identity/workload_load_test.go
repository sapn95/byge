package identity_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"byge/internal/identity"
)

// gate holds every review until it is opened, and can be shut again.
type gate struct {
	mu sync.Mutex
	c  chan struct{}
}

func (g *gate) wait() chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.c
}

func (g *gate) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-g.c:
	default:
		close(g.c)
	}
}

func (g *gate) shut() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.c = make(chan struct{})
}

// gatedPod is a pod whose API server answers only while the gate is open.
func gatedPod(t *testing.T) (p *pod, calls *atomic.Int64, arrived chan struct{}, g *gate) {
	t.Helper()
	calls = new(atomic.Int64)
	arrived = make(chan struct{}, 1000)
	g = &gate{c: make(chan struct{})}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		arrived <- struct{}{}
		<-g.wait()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(answer(true, botUser, "byge")))
	}))
	t.Cleanup(srv.Close)
	// Runs before srv.Close, which waits for the handlers.
	t.Cleanup(g.open)
	return newPod(t, &apiServer{srv: srv}), calls, arrived, g
}

func workloadHandler(p *pod) http.Handler {
	return identity.Middleware(identity.Config{Mode: identity.ModeAccess, Workload: p.v})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
}

func send(ctx context.Context, h http.Handler, peer, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	req.RemoteAddr = peer
	req.Header.Set(identity.WorkloadTokenHeader, token)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// crowd sends one token n times at once and returns when every request has
// read the clock, which each does under the verifier's lock on the way in.
func crowd(p *pod, h http.Handler, first context.Context, token string, n int) (codes chan int, firstCode chan int) {
	var entered atomic.Int64
	now := p.now
	p.v.Now = func() time.Time { entered.Add(1); return now }
	codes, firstCode = make(chan int, n), make(chan int, 1)
	go func() { firstCode <- send(first, h, "10.0.0.1:1", token).Code }()
	for entered.Load() < 1 {
		runtime.Gosched()
	}
	for range n - 1 {
		go func() { codes <- send(context.Background(), h, "10.0.0.1:1", token).Code }()
	}
	for entered.Load() < int64(n) {
		runtime.Gosched()
	}
	return codes, firstCode
}

func TestConcurrentCallsShareOneReview(t *testing.T) {
	p, calls, _, g := gatedPod(t)
	h := workloadHandler(p)
	tok := podToken("a", workloadNow.Add(time.Hour))
	// Round 0 meets an empty cache, round 1 an answer that has gone stale.
	for round, at := range []time.Time{workloadNow, workloadNow.Add(31 * time.Second)} {
		p.now = at
		g.shut()
		codes, first := crowd(p, h, context.Background(), tok, 30)
		g.open()
		refused := 0
		if <-first != 200 {
			refused++
		}
		for range 29 {
			if <-codes != 200 {
				refused++
			}
		}
		if refused != 0 {
			t.Errorf("round %d: %d of 30 refused", round, refused)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("calls = %d, want one per round", got)
	}
}

func TestOneCallerGivingUpDoesNotFailTheOthers(t *testing.T) {
	p, calls, arrived, g := gatedPod(t)
	h := workloadHandler(p)
	ctx, cancel := context.WithCancel(context.Background())
	codes, first := crowd(p, h, ctx, podToken("a", workloadNow.Add(time.Hour)), 5)
	<-arrived
	cancel()
	if code := <-first; code != http.StatusServiceUnavailable {
		t.Errorf("the caller that gave up got %d", code)
	}
	g.open()
	for range 4 {
		if code := <-codes; code != 200 {
			t.Errorf("another caller got %d", code)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", calls.Load())
	}
}

func TestJunkFromOneAddressDoesNotLockOutARotatedToken(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	h := workloadHandler(p)
	good := answer(true, botUser, "byge")
	// Ten seconds of 40 junk tokens a second.
	a.body = answer(false, "")
	for i := range 400 {
		p.now = workloadNow.Add(time.Duration(i) * 25 * time.Millisecond)
		send(context.Background(), h, fmt.Sprintf("10.0.0.66:%d", 1000+i), podToken(fmt.Sprint(i), workloadNow.Add(time.Hour)))
	}
	if got := a.calls.Load(); got > 20 {
		t.Errorf("one address caused %d reviews in 10 s", got)
	}
	a.body = good
	if code := send(context.Background(), h, "10.0.0.2:1", podToken("rotated", workloadNow.Add(time.Hour))).Code; code != 200 {
		t.Errorf("a rotated token from another address got %d", code)
	}
}

func TestManyAddressesStillMeetOneBound(t *testing.T) {
	a := newAPIServer(t)
	a.body = answer(false, "")
	p := newPod(t, a)
	h := workloadHandler(p)
	var last *httptest.ResponseRecorder
	for i := range 3000 {
		last = send(context.Background(), h, fmt.Sprintf("10.%d.%d.1:1", i/250, i%250), podToken(fmt.Sprint(i), workloadNow.Add(time.Hour)))
	}
	if got := a.calls.Load(); got > 30 {
		t.Errorf("calls = %d, want the global burst", got)
	}
	if last.Code != http.StatusServiceUnavailable || last.Header().Get("Retry-After") == "" {
		t.Errorf("over the limit: %d, Retry-After %q", last.Code, last.Header().Get("Retry-After"))
	}
}

func TestAnUnreachableAPIServerIsTryAgain(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	h := workloadHandler(p)
	a.srv.Close()
	rr := send(context.Background(), h, "10.0.0.1:1", podToken("a", workloadNow.Add(time.Hour)))
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Errorf("got %d, Retry-After %q", rr.Code, rr.Header().Get("Retry-After"))
	}
}
