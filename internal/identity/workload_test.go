package identity_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"byge/internal/identity"
)

const (
	botUser   = "system:serviceaccount:example:example-bot"
	otherUser = "system:serviceaccount:example:example-other"
)

var workloadNow = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

// podToken is shaped like a projected token. Only exp is ever read locally.
func podToken(name string, exp time.Time) string {
	claims := fmt.Sprintf(`{"exp":%d,"sub":%q}`, exp.Unix(), name)
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
}

// apiServer stands in for the Kubernetes API server's tokenreviews.
type apiServer struct {
	srv    *httptest.Server
	calls  atomic.Int64
	status int
	body   string
	last   struct {
		auth, path, method string
		token              string
		audiences          []string
	}
}

func answer(authenticated bool, user string, audiences ...string) string {
	b, _ := json.Marshal(map[string]any{"status": map[string]any{
		"authenticated": authenticated, "audiences": audiences,
		"user": map[string]any{"username": user},
	}})
	return string(b)
}

func newAPIServer(t *testing.T) *apiServer {
	t.Helper()
	a := &apiServer{status: http.StatusCreated, body: answer(true, botUser, "byge")}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.calls.Add(1)
		var in struct {
			Spec struct {
				Token     string   `json:"token"`
				Audiences []string `json:"audiences"`
			} `json:"spec"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.last.auth, a.last.path, a.last.method = r.Header.Get("Authorization"), r.URL.Path, r.Method
		a.last.token, a.last.audiences = in.Spec.Token, in.Spec.Audiences
		if a.status == http.StatusTemporaryRedirect {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}))
	t.Cleanup(a.srv.Close)
	return a
}

type pod struct {
	v       *identity.WorkloadVerifier
	now     time.Time
	ownFile string
}

func newPod(t *testing.T, a *apiServer) *pod {
	t.Helper()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	own := filepath.Join(dir, "token")
	write(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.srv.Certificate().Raw})))
	write(t, own, "own-token\n")
	v, err := identity.NewWorkloadVerifier(a.srv.URL, "byge", own, ca,
		[]identity.WorkloadAccount{
			{Username: botUser, Service: "bot", Group: "Bots"},
			{Username: otherUser, Service: "other", Group: "others"},
		}, []string{"bot"})
	if err != nil {
		t.Fatal(err)
	}
	p := &pod{v: v, now: workloadNow, ownFile: own}
	v.Now = func() time.Time { return p.now }
	return p
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (p *pod) verify(token string) (identity.User, error) {
	return p.v.Verify(context.Background(), token, "10.0.0.1")
}

func TestWorkloadTokenIsReviewed(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	tok := podToken("a", workloadNow.Add(10*time.Minute))

	u, err := p.verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if u.Service != "bot" || u.Author() != "service:bot" || len(u.Groups) != 1 || u.Groups[0] != "bots" || !u.Restricted || u.Person() {
		t.Errorf("user = %+v", u)
	}
	if a.last.method != http.MethodPost || a.last.path != "/apis/authentication.k8s.io/v1/tokenreviews" ||
		a.last.auth != "Bearer own-token" || a.last.token != tok || len(a.last.audiences) != 1 || a.last.audiences[0] != "byge" {
		t.Errorf("request = %+v", a.last)
	}

	// The kubelet rotates the app's own token, so it is read again.
	write(t, p.ownFile, "rotated")
	a.body = answer(true, otherUser, "byge")
	u, err = p.verify(podToken("b", workloadNow.Add(10*time.Minute)))
	if err != nil || u.Service != "other" || u.Restricted {
		t.Errorf("second caller = %+v, %v", u, err)
	}
	if a.last.auth != "Bearer rotated" {
		t.Errorf("Authorization = %q, want the token as it is now", a.last.auth)
	}
}

func TestWorkloadTokenIsRefused(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
	}{
		"wrong audience":          {201, answer(true, botUser, "hushaut")},
		"no audience in status":   {201, answer(true, botUser)},
		"authenticated false":     {201, answer(false, botUser, "byge")},
		"unknown user":            {201, answer(true, "system:serviceaccount:example:nobody", "byge")},
		"empty user":              {201, answer(true, "", "byge")},
		"not JSON":                {201, "<html>"},
		"trailing garbage":        {201, answer(true, botUser, "byge") + "x"},
		"empty answer":            {201, ""},
		"oversized answer":        {201, answer(true, botUser, "byge") + strings.Repeat(" ", 64<<10)},
		"server error":            {500, answer(true, botUser, "byge")},
		"forbidden to review":     {403, answer(true, botUser, "byge")},
		"redirect":                {307, ""},
		"error text in the reply": {201, `{"status":{"authenticated":false,"error":"leak-me"}}`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			a := newAPIServer(t)
			a.status, a.body = c.status, c.body
			p := newPod(t, a)
			tok := podToken("a", workloadNow.Add(time.Minute))
			u, err := p.verify(tok)
			if err == nil {
				t.Fatalf("accepted as %+v", u)
			}
			if strings.Contains(err.Error(), tok) || strings.Contains(err.Error(), "leak-me") {
				t.Errorf("the error quotes what it must not: %v", err)
			}
			if a.calls.Load() != 1 {
				t.Errorf("calls = %d, want 1: a redirect must not be followed", a.calls.Load())
			}
		})
	}
}

func TestWorkloadAPIServerDown(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	a.srv.Close()
	if _, err := p.verify(podToken("a", workloadNow.Add(time.Minute))); err == nil {
		t.Fatal("accepted with no API server")
	}
}

func TestWorkloadCertificateIsVerified(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	// The same client with no CA of ours: the test server's certificate is not
	// one the system trusts.
	b := newAPIServer(t)
	p.v.APIURL = b.srv.URL
	p.v.HTTP.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
	if _, err := p.verify(podToken("a", workloadNow.Add(time.Minute))); err == nil || b.calls.Load() != 0 {
		t.Fatalf("err = %v, calls = %d; an untrusted server was talked to", err, b.calls.Load())
	}
}

func TestWorkloadCache(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	long := podToken("long", workloadNow.Add(10*time.Minute))
	short := podToken("short", workloadNow.Add(10*time.Second))
	for _, tok := range []string{long, long, short, short} {
		if _, err := p.verify(tok); err != nil {
			t.Fatal(err)
		}
	}
	if a.calls.Load() != 2 {
		t.Fatalf("calls = %d, want one per token", a.calls.Load())
	}

	// Past exp: refused, although it was cached less than 30 s ago, and the
	// API server is not asked.
	p.now = workloadNow.Add(10 * time.Second)
	if _, err := p.verify(short); err == nil {
		t.Error("a token was accepted at its expiry")
	}
	p.now = workloadNow.Add(29 * time.Second)
	if _, err := p.verify(long); err != nil || a.calls.Load() != 2 {
		t.Errorf("at 29 s: %v, calls %d", err, a.calls.Load())
	}

	// Past 30 s the answer is asked for again, and a revoked token is out.
	p.now = workloadNow.Add(30 * time.Second)
	a.body = answer(false, "")
	if _, err := p.verify(long); err == nil || a.calls.Load() != 3 {
		t.Errorf("at 30 s: %v, calls %d", err, a.calls.Load())
	}
}

func TestWorkloadJunkIsBounded(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	good := podToken("good", workloadNow.Add(10*time.Minute))
	if _, err := p.verify(good); err != nil {
		t.Fatal(err)
	}
	p.now = workloadNow.Add(time.Minute)

	// What cannot be a live token never reaches the API server.
	for _, junk := range []string{"", "junk", "a.b.c", "e30.e30.sig", podToken("old", workloadNow), strings.Repeat("x", 9<<10)} {
		if _, err := p.verify(junk); err == nil {
			t.Errorf("accepted %.20q", junk)
		}
	}
	if a.calls.Load() != 1 {
		t.Fatalf("calls = %d, want none for junk", a.calls.Load())
	}

	// What looks like one is reviewed at a bounded rate.
	a.body = answer(false, "")
	for i := range 100 {
		_, _ = p.verify(podToken(fmt.Sprint(i), workloadNow.Add(time.Hour)))
	}
	// The first token came out of the same address's burst of 5, a minute ago.
	if got := a.calls.Load(); got != 6 {
		t.Errorf("calls = %d, want the burst of 5 after the first", got)
	}

	// The flood does not lock out a token that was accepted before.
	a.body = answer(true, botUser, "byge")
	if _, err := p.verify(good); err != nil {
		t.Errorf("a known pod was locked out by junk: %v", err)
	}
}

func TestWorkloadCacheIsBounded(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	// One new token every second stays inside the rate.
	for i := range 300 {
		p.now = workloadNow.Add(time.Duration(i) * time.Second)
		if _, err := p.verify(podToken(fmt.Sprint(i), workloadNow.Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
	}
	if n := identity.CachedTokens(p.v); n > 128 {
		t.Errorf("%d tokens cached, want at most 128", n)
	}
}

func TestWorkloadSetupIsAllOrNothing(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	own := filepath.Join(dir, "token")
	missing := filepath.Join(dir, "missing")
	write(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.srv.Certificate().Raw})))
	write(t, own, "  \n")
	junk := filepath.Join(dir, "junk")
	write(t, junk, "not a certificate")
	for name, files := range map[string][2]string{
		"no CA": {p.ownFile, missing}, "CA is no certificate": {p.ownFile, junk},
		"no own token": {missing, ca}, "empty own token": {own, ca},
	} {
		if _, err := identity.NewWorkloadVerifier(a.srv.URL, "byge", files[0], files[1], nil, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// The own token gone later is a refusal, not a request without one.
	if err := os.Remove(p.ownFile); err != nil {
		t.Fatal(err)
	}
	if _, err := p.verify(podToken("a", workloadNow.Add(time.Minute))); err == nil || a.calls.Load() != 0 {
		t.Errorf("err = %v, calls = %d", err, a.calls.Load())
	}
}

func TestWorkloadMiddleware(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	s := newSigner(t, "k1")
	access := verifierFor(certServer(t, nil, s))
	assertion := s.token(t, "RS256", nil)
	good := podToken("good", workloadNow.Add(time.Minute))
	bad := "not-a-token"

	cfg := identity.Config{
		Mode: identity.ModeAccess, Verifier: access, Workload: p.v,
		ServiceHeader: "X-Legacy", ServiceGroup: "service", Required: true,
	}
	type result struct {
		code int
		user identity.User
		body string
	}
	serve := func(cfg identity.Config, method, path string, headers ...string) result {
		var got result
		h := identity.Middleware(cfg)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got.user = identity.FromContext(r.Context())
		}))
		req := httptest.NewRequest(method, path, nil)
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Add(headers[i], headers[i+1])
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		got.code, got.body = rr.Code, rr.Body.String()
		return got
	}
	const wh = identity.WorkloadTokenHeader
	const ah = identity.AccessAssertionHeader

	if r := serve(cfg, "GET", "/", wh, good); r.code != 200 || r.user.Service != "bot" {
		t.Errorf("token: %+v", r)
	}
	refused := map[string][]string{
		"invalid token":                        {wh, bad},
		"empty token":                          {wh, ""},
		"two tokens":                           {wh, good, wh, good},
		"token and assertion":                  {wh, good, ah, assertion},
		"invalid token and assertion":          {wh, bad, ah, assertion},
		"invalid token and the legacy header":  {wh, bad, "X-Legacy", "1"},
		"invalid token and a broken assertion": {wh, bad, ah, "broken"},
	}
	for name, headers := range refused {
		for _, path := range []string{"/", "/api/v1/boards", "/healthz"} {
			r := serve(cfg, "GET", path, headers...)
			if r.code != 403 || !r.user.Anonymous() {
				t.Errorf("%s on %s: %+v", name, path, r)
			}
			if strings.Contains(r.body, good) || strings.Contains(r.body, bad) {
				t.Errorf("%s: the answer echoes the token: %s", name, r.body)
			}
			if strings.HasPrefix(path, "/api/") && !json.Valid([]byte(r.body)) {
				t.Errorf("%s: the API refusal is not JSON: %s", name, r.body)
			}
		}
	}
	// Without a token the header works as before, restricted only when named.
	if r := serve(cfg, "DELETE", "/x", "X-Legacy", "1"); r.code != 200 || r.user.Service != identity.ServiceCaller || r.user.Restricted {
		t.Errorf("legacy header: %+v", r)
	}
	limited := cfg
	limited.RestrictedServices = []string{identity.ServiceCaller}
	if r := serve(limited, "DELETE", "/x", "X-Legacy", "1"); r.code != 403 {
		t.Errorf("restricted legacy DELETE: %+v", r)
	}

	for _, c := range []struct{ method, path string }{
		{"DELETE", "/api/v1/cards/x"}, {"DELETE", "/anything-new"}, {"POST", "/cards/x/delete"}, {"POST", "/b/x/delete/"},
	} {
		if r := serve(cfg, c.method, c.path, wh, good); r.code != 403 || !r.user.Anonymous() {
			t.Errorf("restricted %s %s: %+v", c.method, c.path, r)
		}
	}
	a.body = answer(true, otherUser, "byge")
	if r := serve(cfg, "DELETE", "/api/v1/cards/x", wh, podToken("other", workloadNow.Add(time.Minute))); r.code != 200 || r.user.Service != "other" {
		t.Errorf("unrestricted DELETE: %+v", r)
	}

	// Not configured: the header is not read at all.
	off := identity.Config{Mode: identity.ModeAccess, Verifier: access, ServiceHeader: "X-Legacy", ServiceGroup: "service"}
	if r := serve(off, "GET", "/", wh, bad); r.code != 200 || !r.user.Anonymous() {
		t.Errorf("off: %+v", r)
	}
	if r := serve(off, "GET", "/", wh, bad, ah, assertion); r.code != 200 || r.user.Email == "" {
		t.Errorf("off, with an assertion: %+v", r)
	}
}

func TestWorkloadTokenExpiringDuringTheReview(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	asked := 0
	// The clock passes exp between the check before the call and the answer.
	p.v.Now = func() time.Time {
		asked++
		return workloadNow.Add(time.Duration(asked-1) * time.Minute)
	}
	if u, err := p.verify(podToken("a", workloadNow.Add(30*time.Second))); err == nil || a.calls.Load() != 1 {
		t.Errorf("accepted as %+v, calls %d", u, a.calls.Load())
	}
}

func TestWorkloadReviewTimesOut(t *testing.T) {
	hang := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(hang) })
	p := newPod(t, &apiServer{srv: srv})
	p.v.Timeout = 20 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		_, err := p.verify(podToken("a", workloadNow.Add(time.Hour)))
		done <- err
	}()
	// The guard only ends a run in which the timeout is gone.
	select {
	case err := <-done:
		if !errors.Is(err, identity.ErrWorkloadUnavailable) {
			t.Errorf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a review of a hanging API server never ended")
	}
}

// A revoked token is junk like any other. Left among the known ones it would
// spend the budget that is there for the pods still accepted.
func TestWorkloadRevokedTokenIsForgotten(t *testing.T) {
	a := newAPIServer(t)
	p := newPod(t, a)
	tok := podToken("a", workloadNow.Add(time.Hour))
	if _, err := p.verify(tok); err != nil {
		t.Fatal(err)
	}
	p.now = workloadNow.Add(time.Minute)
	a.body = answer(false, "")
	for range 50 {
		_, _ = p.verify(tok)
	}
	// One review that revokes it, then the address's burst of 5.
	if got := a.calls.Load(); got != 1+1+5 {
		t.Errorf("calls = %d, want 7", got)
	}
	if n := identity.CachedTokens(p.v); n != 0 {
		t.Errorf("%d tokens still cached", n)
	}
}

func TestWorkloadTrackedAddressesAreBounded(t *testing.T) {
	a := newAPIServer(t)
	a.body = answer(false, "")
	p := newPod(t, a)
	for i := range 3000 {
		p.now = workloadNow.Add(time.Duration(i) * time.Millisecond)
		_, _ = p.v.Verify(context.Background(), podToken(fmt.Sprint(i), workloadNow.Add(time.Hour)), fmt.Sprint("peer-", i))
	}
	if n := identity.TrackedAddresses(p.v); n != 1024 {
		t.Errorf("%d addresses tracked, want 1024", n)
	}
}

func TestRefusalsAreLoggedAtABoundedRate(t *testing.T) {
	a := newAPIServer(t)
	a.body = answer(false, "")
	p := newPod(t, a)
	type line struct {
		method, path, peer, reason string
		suppressed                 int
	}
	var lines []line
	now := workloadNow
	h := identity.Middleware(identity.Config{
		Mode: identity.ModeAccess, Workload: p.v, Required: true,
		Now: func() time.Time { return now },
		OnRefusal: func(method, path, peer, reason string, suppressed int) {
			lines = append(lines, line{method, path, peer, reason, suppressed})
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	tok := podToken("secret-token", workloadNow.Add(time.Hour))
	hit := func(method, target string, headers ...string) {
		req := httptest.NewRequest(method, target, nil)
		req.RemoteAddr = "10.0.0.9:5555"
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Add(headers[i], headers[i+1])
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	const wh = identity.WorkloadTokenHeader

	hit("GET", "/api/v1/boards?q=private", wh, tok)
	hit("GET", "/x", wh, tok, wh, tok)
	hit("GET", "/y")
	if len(lines) != 3 {
		t.Fatalf("lines = %+v, want one per refusal", lines)
	}
	first := lines[0]
	if first.method != "GET" || first.path != "/api/v1/boards" || first.peer != "10.0.0.9" || first.reason == "" {
		t.Errorf("line = %+v", first)
	}
	for _, l := range lines {
		if text := fmt.Sprintf("%+v", l); strings.Contains(text, tok) || strings.Contains(text, "private") || strings.Contains(text, "192.0.2.1") {
			t.Errorf("the line carries what it must not: %s", text)
		}
	}

	for range 100 {
		hit("GET", "/y")
	}
	if len(lines) != 10 {
		t.Errorf("%d lines, want the burst of 10", len(lines))
	}
	now = now.Add(time.Second)
	hit("GET", "/y")
	if last := lines[len(lines)-1]; len(lines) != 11 || last.suppressed != 93 {
		t.Errorf("%d lines, last %+v", len(lines), last)
	}
}
