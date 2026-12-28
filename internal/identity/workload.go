package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// WorkloadTokenHeader carries a pod's projected service account token, raw and
// without "Bearer". Its value is never logged and never put into an error.
const WorkloadTokenHeader = "X-Workload-Token"

// WorkloadAccount maps one Kubernetes user to the service it is on the board.
type WorkloadAccount struct {
	// Username is system:serviceaccount:<namespace>:<name>.
	Username string
	// Service is what User.Service carries, so the author is service:<name>.
	Service string
	// Group is the idp group the service holds, which a board can grant.
	Group string
}

const (
	tokenReviewPath = "/apis/authentication.k8s.io/v1/tokenreviews"
	// reviewTimeout bounds one TokenReview.
	reviewTimeout = 3 * time.Second
	// maxReviewBody is far above a real TokenReview answer, which is a
	// kilobyte or two plus the token it echoes.
	maxReviewBody = 64 << 10
	// maxWorkloadToken is far above a projected service account token.
	maxWorkloadToken = 8 << 10
	// positiveTTL is how long one accepted answer is reused.
	positiveTTL = 30 * time.Second
	// maxCached bounds the cache. Only accepted tokens are kept, so junk
	// cannot fill it.
	maxCached = 128
)

// bucket is a token bucket. It is what keeps a flood of made-up tokens from
// becoming a flood of requests to the API server.
type bucket struct {
	left  float64
	at    time.Time
	burst float64
	rate  float64 // per second
}

func (b *bucket) take(now time.Time) bool {
	if b.at.IsZero() {
		b.left = b.burst
	} else if d := now.Sub(b.at).Seconds(); d > 0 {
		b.left = min(b.burst, b.left+d*b.rate)
	}
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

type reviewed struct {
	user  User
	fresh time.Time // the answer is reused until then
	exp   time.Time // the token's own expiry
}

// WorkloadVerifier asks the Kubernetes API server, by TokenReview, whose a
// service account token is. It accepts a token only when the server says it is
// authenticated, for this audience, as a user that is on the list.
type WorkloadVerifier struct {
	// APIURL is https://kubernetes.default.svc.
	APIURL string
	// Audience is this application's own audience.
	Audience string
	// Accounts is the allow list.
	Accounts []WorkloadAccount
	// Restricted names the services that may not delete or administer.
	Restricted []string
	// TokenFile is this application's own token, read again for every review
	// because the kubelet rotates it.
	TokenFile string
	// HTTP talks to the API server. NewWorkloadVerifier builds one that trusts
	// the cluster CA and nothing else.
	HTTP *http.Client
	Now  func() time.Time
	// Timeout bounds one review. Zero means reviewTimeout.
	Timeout time.Duration

	mu    sync.Mutex
	cache map[[sha256.Size]byte]reviewed
	// Two buckets, so that junk spending the first cannot stop a token that was
	// accepted before from being reviewed again.
	unknown bucket
	known   bucket
}

// NewWorkloadVerifier reads the cluster CA and checks that the application's
// own token is there, so that half a setup stops the process at start.
func NewWorkloadVerifier(apiURL, audience, tokenFile, caFile string, accounts []WorkloadAccount, restricted []string) (*WorkloadVerifier, error) {
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("identity: cluster CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("identity: cluster CA: no certificate in %s", caFile)
	}
	v := &WorkloadVerifier{
		APIURL: apiURL, Audience: audience, TokenFile: tokenFile,
		Accounts: accounts, Restricted: restricted,
		HTTP: &http.Client{
			// No Proxy: the request carries two credentials and goes to the
			// cluster's own API server.
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
			// A redirect would take the token somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if _, err := v.ownToken(); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *WorkloadVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *WorkloadVerifier) ownToken() (string, error) {
	raw, err := os.ReadFile(v.TokenFile)
	if err != nil {
		return "", fmt.Errorf("identity: own service account token: %w", err)
	}
	t := strings.TrimSpace(string(raw))
	if t == "" {
		return "", errors.New("identity: own service account token is empty")
	}
	return t, nil
}

// tokenExpiry reads exp out of a JWT without verifying anything. It is used to
// turn away what cannot be a live token before the API server is asked, and to
// keep the cache from outliving the token. It never accepts a token.
func tokenExpiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("identity: workload token is not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, errors.New("identity: workload token is not a JWT")
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.Exp <= 0 {
		return time.Time{}, errors.New("identity: workload token carries no expiry")
	}
	return time.Unix(c.Exp, 0), nil
}

// Verify returns the service a token belongs to. Every failure is an error.
func (v *WorkloadVerifier) Verify(ctx context.Context, token string) (User, error) {
	if token == "" || len(token) > maxWorkloadToken {
		return User{}, errors.New("identity: workload token is empty or too long")
	}
	exp, err := tokenExpiry(token)
	if err != nil {
		return User{}, err
	}
	key := sha256.Sum256([]byte(token))

	v.mu.Lock()
	now := v.now()
	if !now.Before(exp) {
		delete(v.cache, key)
		v.mu.Unlock()
		return User{}, errors.New("identity: workload token has expired")
	}
	e, known := v.cache[key]
	if known && now.Before(e.fresh) {
		v.mu.Unlock()
		return e.user, nil
	}
	b := &v.unknown
	b.burst, b.rate = 10, 2
	if known {
		b = &v.known
		b.burst, b.rate = 20, 10
	}
	allowed := b.take(now)
	v.mu.Unlock()
	if !allowed {
		return User{}, errors.New("identity: too many token reviews, try again shortly")
	}

	u, err := v.review(ctx, token)

	v.mu.Lock()
	defer v.mu.Unlock()
	if err != nil {
		if errors.Is(err, errRefused) {
			delete(v.cache, key)
		}
		return User{}, err
	}
	// Counted from before the call, so a slow answer does not stretch it.
	// The answer can arrive after the token has run out.
	if !v.now().Before(exp) {
		return User{}, errors.New("identity: workload token has expired")
	}
	// The expiry is checked before the cache is read, so this never outlives it.
	v.put(key, reviewed{user: u, fresh: now.Add(positiveTTL), exp: exp}, now)
	return u, nil
}

// put stores an accepted token, making room first. The caller holds the lock.
func (v *WorkloadVerifier) put(key [sha256.Size]byte, e reviewed, now time.Time) {
	if v.cache == nil {
		v.cache = map[[sha256.Size]byte]reviewed{}
	}
	if _, ok := v.cache[key]; !ok && len(v.cache) >= maxCached {
		for k, old := range v.cache {
			if !now.Before(old.exp) {
				delete(v.cache, k)
			}
		}
		for k := range v.cache {
			if len(v.cache) < maxCached {
				break
			}
			delete(v.cache, k)
		}
	}
	v.cache[key] = e
}

type tokenReview struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		Token     string   `json:"token"`
		Audiences []string `json:"audiences"`
	} `json:"spec"`
}

type tokenReviewAnswer struct {
	Status struct {
		Authenticated bool     `json:"authenticated"`
		Audiences     []string `json:"audiences"`
		User          struct {
			Username string `json:"username"`
		} `json:"user"`
	} `json:"status"`
}

// errRefused is an answer that arrived and said no, as opposed to no answer.
var errRefused = errors.New("identity: workload token refused")

// review asks the API server. Neither the token, the request nor the answer is
// quoted in an error: the server's status.error is free text about the token.
func (v *WorkloadVerifier) review(ctx context.Context, token string) (User, error) {
	own, err := v.ownToken()
	if err != nil {
		return User{}, err
	}
	in := tokenReview{APIVersion: "authentication.k8s.io/v1", Kind: "TokenReview"}
	in.Spec.Token, in.Spec.Audiences = token, []string{v.Audience}
	body, err := json.Marshal(in)
	if err != nil {
		return User{}, err
	}
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = reviewTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.APIURL+tokenReviewPath, bytes.NewReader(body))
	if err != nil {
		return User{}, err
	}
	req.Header.Set("Authorization", "Bearer "+own)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := v.HTTP.Do(req)
	if err != nil {
		return User{}, fmt.Errorf("identity: token review: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusOK {
		return User{}, fmt.Errorf("identity: token review: API server answered %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReviewBody+1))
	if err != nil {
		return User{}, fmt.Errorf("identity: token review: %w", err)
	}
	if len(raw) > maxReviewBody {
		return User{}, errors.New("identity: token review: answer is too large")
	}
	var out tokenReviewAnswer
	if err := json.Unmarshal(raw, &out); err != nil {
		return User{}, errors.New("identity: token review: answer is not a TokenReview")
	}
	if !out.Status.Authenticated {
		return User{}, fmt.Errorf("%w: not authenticated", errRefused)
	}
	// An API server that ignores audiences answers without them, and then
	// "authenticated" means for the API server and not for this application.
	if !slices.Contains(out.Status.Audiences, v.Audience) {
		return User{}, fmt.Errorf("%w: not for this audience", errRefused)
	}
	for _, a := range v.Accounts {
		if a.Username == out.Status.User.Username {
			return User{
				Service:    a.Service,
				Groups:     normalGroups([]string{a.Group}),
				Restricted: slices.Contains(v.Restricted, a.Service),
			}, nil
		}
	}
	return User{}, fmt.Errorf("%w: the account is not on the allow list", errRefused)
}
