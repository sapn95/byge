// Package identity answers one question for a request: who is making it.
//
// Three modes, because the same binary runs in three situations. In none the
// board has no users and every request is anonymous. In proxy a reverse proxy
// in front of the app has already authenticated the caller and states the
// result in a header. In access the app is behind Cloudflare Access, which
// sends a signed assertion the app verifies itself.
//
// The distinction between proxy and access is not cosmetic. A header can be
// set by anything that can reach the port, so proxy mode is only sound when
// the app is unreachable except through the proxy. The Access assertion is a
// JWT signed by Cloudflare, so a caller cannot forge one even on an exposed
// port. Prefer access wherever it is available.
//
// Neither mode refuses a caller on its own. Both establish who somebody is when
// they say, and a request arriving with no header and no assertion is served
// anonymously with every write the board has. Config.Required is what closes
// that, and a port reachable any other way needs it.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Mode selects how a request's user is established.
type Mode string

const (
	// ModeNone treats every request as anonymous.
	ModeNone Mode = "none"
	// ModeProxy trusts a header set by a trusted reverse proxy.
	ModeProxy Mode = "proxy"
	// ModeAccess verifies a Cloudflare Access JWT.
	ModeAccess Mode = "access"
)

// User is who a request is from. The zero User is anonymous.
type User struct {
	Email string
	// Name is a display name when the provider supplies one, else empty.
	Name string
	// Service names a machine credential when the caller is one rather than
	// somebody. A Cloudflare Access service token proves possession of a
	// secret and establishes no person: the assertion arrives with the token's
	// name in it and no address anywhere.
	Service string
	// Groups are group names the identity provider sent with this request,
	// lowercased, sorted and without duplicates. They are not the groups kept
	// in this database; those are looked up by address. A board can be granted
	// a role on either kind, which is what lets a deployment with an identity
	// provider worth the name skip keeping its own membership lists.
	//
	// Whether these can be trusted is the deployment's question and not this
	// package's. In access mode they are claims inside a signed assertion. In
	// proxy mode they are a header, and a header is only as good as the thing
	// in front of the port: anything that reaches the port another way sets
	// its own. That was already true of the address, but an address only
	// decided whose name went on a card and a group now decides who may write.
	Groups []string
	// Restricted marks a service the deployment configured as one that may not
	// delete anything or administer a board, whatever its group is granted.
	Restricted bool
}

// normalGroups is how a list of group names from anywhere becomes the list a
// grant is matched against: trimmed, lowercased, deduplicated and sorted. A
// provider that changes the case or the order it sends between one sign-in
// and the next must not change what a caller may do.
func normalGroups(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, g := range in {
		g = strings.ToLower(strings.TrimSpace(g))
		if g == "" || seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// Anonymous reports whether the request carries no identity at all.
//
// A service token is not anonymous. Something proved which caller it was; it
// simply was not a person, which is a different question and has its own
// answer below.
func (u User) Anonymous() bool { return u.Email == "" && u.Service == "" }

// Person reports whether there is somebody behind the request.
//
// Anything that writes a name onto a card asks this rather than Anonymous: a
// machine has no address to put there, and "@me" has nobody to mean.
func (u User) Person() bool { return u.Email != "" }

// Author is what goes on something this caller wrote, and what a later request
// is compared against to decide whether it may take it back.
//
// A machine gets its token's name rather than the empty string an address-less
// caller would otherwise carry. Two service tokens both writing "" made every
// comment either of them left deletable by the other, and by anything else
// reaching a board whose AUTH_REQUIRED is off.
//
// It is still empty when nobody is behind the request and there is no token,
// which is the deployment with no authentication at all. Everybody there is
// the same caller, so matching them to each other is the only thing left.
func (u User) Author() string {
	switch {
	case u.Email != "":
		return u.Email
	case u.Service != "":
		return "service:" + u.Service
	default:
		return ""
	}
}

// Display is what to show in the interface: the name the provider gave, else
// a name read out of the address, else the machine's name, else "anonymous".
func (u User) Display() string {
	switch {
	case u.Name != "":
		return u.Name
	case u.Email != "":
		return nameFromAddress(u.Email)
	case u.Service != "":
		return u.Service
	default:
		return "anonymous"
	}
}

// nameFromAddress reads a person's name out of an address when the address is
// shaped like one, and hands back the local part untouched when it is not.
//
// The reason to bother: Cloudflare Access only carries a name claim when the
// identity provider supplies one, and a one-time-PIN login supplies nothing.
// Without this the board is a wall of "sebastian.winterberger2", which is
// worse than a name and worse than an address.
//
// Guessing is bounded on purpose. A local part that is not several alphabetic
// words is left exactly as it was, so a login id like "u236858" stays itself
// instead of becoming "U236858".
func nameFromAddress(addr string) string {
	local := addr
	if i := strings.IndexByte(local, '@'); i > 0 {
		local = local[:i]
		// A +tag is routing, not part of anyone's name. Only inside an
		// address, though: an identity that is not an address at all keeps
		// every character it came with, plus sign included.
		if i := strings.IndexByte(local, '+'); i > 0 {
			local = local[:i]
		}
	}

	words := strings.FieldsFunc(local, func(r rune) bool { return r == '.' || r == '_' })
	if len(words) < 2 {
		return local
	}
	for i, w := range words {
		// A trailing number is a disambiguator the directory added, not part
		// of the name: sebastian.winterberger2 is one person, once.
		w = strings.TrimRight(w, "0123456789")
		if !isName(w) {
			return local
		}
		words[i] = title(w)
	}
	return strings.Join(words, " ")
}

// isName reports whether w could be a word of a name: at least two letters,
// and nothing in it that is not a letter or an internal hyphen.
func isName(w string) bool {
	letters := 0
	for i, r := range w {
		switch {
		case unicode.IsLetter(r):
			letters++
		case r == '-' && i > 0 && i < len(w)-1:
		default:
			return false
		}
	}
	return letters >= 2
}

// title uppercases the first letter of every hyphen-separated part and leaves
// the rest of each alone, so "anne-marie" becomes "Anne-Marie" and a surname
// that already carries its own capital, like "McLeod", keeps it.
func title(w string) string {
	out := make([]rune, 0, len(w))
	upNext := true
	for _, r := range w {
		if upNext && unicode.IsLetter(r) {
			r = unicode.ToUpper(r)
			upNext = false
		} else if r == '-' {
			upNext = true
		}
		out = append(out, r)
	}
	return string(out)
}

// Initials is up to two letters for an avatar bubble: the first letter of the
// first and last words of Display. Runes and not bytes, so a name that starts
// outside ASCII is not cut in half.
func (u User) Initials() string {
	words := strings.Fields(u.Display())
	if len(words) == 0 {
		return ""
	}
	first := firstRune(words[0])
	if len(words) == 1 {
		return first
	}
	return first + firstRune(words[len(words)-1])
}

// firstRune is the first letter of s, upper-cased, or "" when s holds none.
// Letters only: a bubble reading "1A" for "123 Alice" says less than "A".
func firstRune(s string) string {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return string(unicode.ToUpper(r))
		}
	}
	return ""
}

type ctxKey struct{}

// NewContext returns ctx carrying u.
func NewContext(ctx context.Context, u User) context.Context {
	return context.WithValue(ctx, ctxKey{}, u)
}

// FromContext returns the user carried by ctx. The zero User when there is
// none, so callers that do not care about the difference need no second
// return value.
func FromContext(ctx context.Context) User {
	u, _ := ctx.Value(ctxKey{}).(User)
	return u
}

// Config configures Middleware.
type Config struct {
	Mode Mode
	// Header is the header read in ModeProxy.
	Header string
	// GroupsHeader is the header read in ModeProxy for the caller's groups,
	// one comma-separated list. Empty means the proxy sends none and only
	// groups kept in this database apply. See User.Groups for what trusting
	// it costs.
	GroupsHeader string
	// ServiceHeader, in ModeAccess only, marks a request as the configured
	// service identity by its mere presence. The trust basis is the network
	// policy in front of the port, the same basis ModeProxy's Header relies
	// on. Empty disables it.
	ServiceHeader string
	// ServiceGroup is the single idp group the service caller is treated as
	// holding, so a board can grant it. Empty disables the service identity.
	ServiceGroup string
	// Verifier validates the assertion in ModeAccess.
	Verifier interface {
		Verify(ctx context.Context, token string) (User, error)
	}
	// Workload verifies a pod's service account token in ModeAccess. Nil, the
	// default, leaves X-Workload-Token unread.
	Workload interface {
		Verify(ctx context.Context, token, peer string) (User, error)
	}
	// OnRefusal is told about requests this middleware turns away, at a
	// bounded rate. suppressed counts the ones since the last call that it was
	// not told about. No token and no header value is among the arguments.
	OnRefusal func(method, path, peer, reason string, suppressed int)
	// Now is the clock that rate runs on.
	Now func() time.Time
	// RestrictedServices names the services that may not delete or administer,
	// for the one service identity that is not a workload token: the header.
	RestrictedServices []string
	// OnError is called when an assertion is present but does not verify.
	// The request continues as anonymous rather than being refused here,
	// because refusing on a verification error would turn a key rotation into
	// an outage. Whether an anonymous request is then served at all is
	// Required's decision, two fields down.
	OnError func(err error)
	// Required refuses a request that arrives with no identity instead of
	// serving it anonymously.
	//
	// Identifying a caller and letting an unidentified one through are two
	// different things, and only this closes the second. A proxy or an Access
	// tunnel in front of the board sets a header or an assertion, and anything
	// that reaches the port another way sets neither: on a LAN NodePort, or a
	// port published beside the tunnel, that is a caller with every write the
	// board has. Off by default, because a board with no second way in is not
	// made safer by it and a deployment that turns it on has to know that a key
	// rotation now refuses the page rather than drawing it signed out.
	//
	// The paths ProbePath names stay open whatever this says.
	Required bool
}

// ProbePath reports whether a path is served without an identity even when one
// is required: a kubelet has no assertion to present, and a liveness probe that
// gets a 403 restarts a healthy container in a loop. Neither path answers
// anything about a board, which is what makes them safe to leave out.
//
// A function rather than an exported set, so that what a deployment lets
// through unauthenticated cannot be widened from another package.
func ProbePath(p string) bool { return p == "/healthz" || p == "/readyz" }

// The header Cloudflare Access sets on every request it forwards.
const AccessAssertionHeader = "Cf-Access-Jwt-Assertion"

// ServiceCaller is the name a header-identified in-cluster service carries in
// User.Service. It is not an address: Author() renders it "service:<name>" and
// Person() stays false, so the caller writes no name onto a card and is never
// mistaken for the bootstrap owner.
const ServiceCaller = "aemtli"

// Middleware puts the request's user into the context.
func Middleware(cfg Config) func(http.Handler) http.Handler {
	header := cfg.Header
	if header == "" {
		header = "X-Forwarded-Email"
	}
	onErr := cfg.OnError
	if onErr == nil {
		onErr = func(error) {}
	}

	refused := refusalLog(cfg.OnRefusal, cfg.Now)
	// turnAway refuses and says so in the log.
	turnAway := func(w http.ResponseWriter, r *http.Request, status int, msg, reason string) {
		refused(r, reason)
		refuse(w, r, status, msg)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var u User
			switch cfg.Mode {
			case ModeProxy:
				u.Email = strings.TrimSpace(r.Header.Get(header))
				// Only beside an address. Groups with nobody behind them are
				// a header the request set about a caller the proxy did not
				// name, and Principals drops them anyway; not reading them is
				// how that stays true if it ever stops dropping them.
				if u.Email != "" && cfg.GroupsHeader != "" {
					u.Groups = normalGroups(strings.Split(r.Header.Get(cfg.GroupsHeader), ","))
				}
			case ModeAccess:
				if tok := r.Header.Get(AccessAssertionHeader); tok != "" && cfg.Verifier != nil {
					v, err := cfg.Verifier.Verify(r.Context(), tok)
					if err != nil {
						onErr(err)
					} else {
						u = v
					}
				}
				// A trusted in-cluster caller that carries no assertion. Only
				// when the request did not already verify as somebody, so a
				// real person is never overridden by the header, and only when
				// the header is set, which the config gates on access mode and
				// on the group being set too. Presence is the signal; the
				// value is not read. The network policy in front of the port
				// is the trust basis — see the package doc on what a header is
				// worth, and docs/adr/0005.
				//
				// A request with a workload token never gets this far into the
				// header: the token decides, or the request is refused.
				switch tokens := r.Header.Values(WorkloadTokenHeader); {
				case cfg.Workload != nil && len(tokens) > 0:
					if !u.Anonymous() {
						turnAway(w, r, http.StatusForbidden, "Send one identity: a sign-in or a workload token, not both.",
							"a sign-in and a workload token on one request")
						return
					}
					if len(tokens) != 1 {
						turnAway(w, r, http.StatusForbidden, "The workload token was refused.", "more than one workload token")
						return
					}
					v, err := cfg.Workload.Verify(r.Context(), tokens[0], peerHost(r))
					if errors.Is(err, ErrWorkloadUnavailable) {
						w.Header().Set("Retry-After", retryAfter)
						turnAway(w, r, http.StatusServiceUnavailable,
							"The workload token cannot be checked right now, try again.", err.Error())
						return
					}
					if err != nil {
						turnAway(w, r, http.StatusForbidden, "The workload token was refused.", err.Error())
						return
					}
					u = v
				case u.Anonymous() && cfg.ServiceHeader != "" && r.Header.Get(cfg.ServiceHeader) != "":
					u = User{
						Service:    ServiceCaller,
						Groups:     normalGroups([]string{cfg.ServiceGroup}),
						Restricted: slices.Contains(cfg.RestrictedServices, ServiceCaller),
					}
				}
			}
			// The service layer refuses what a restricted service may not do.
			// This refuses the two shapes a delete takes on the wire as well,
			// so that a route added later is closed before anybody thinks
			// about it.
			if u.Restricted && deletes(r) {
				turnAway(w, r, http.StatusForbidden, "This service may not delete.",
					"service "+u.Service+" may not delete")
				return
			}
			if u.Anonymous() {
				if cfg.Required && !ProbePath(r.URL.Path) {
					// 403 rather than 401: there is no scheme a browser could
					// satisfy by asking again, and whatever should have signed
					// this request in was not in front of it.
					// Said in the log only where workload tokens are on, so a
					// deployment without them logs what it always did.
					if cfg.Workload != nil {
						refused(r, "no identity")
					}
					http.Error(w, "This board is only reachable through the sign-in in front of it.", http.StatusForbidden)
					return
				}
			} else {
				r = r.WithContext(NewContext(r.Context(), u))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// deletes reports whether a request is a DELETE, or one of the pages' POSTs
// that stand in for one.
func deletes(r *http.Request) bool {
	return r.Method == http.MethodDelete ||
		(r.Method == http.MethodPost && strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/delete"))
}

// retryAfter is what a caller is told to wait, in seconds, when its token could
// not be checked.
const retryAfter = "5"

// peerHost is the address of the TCP connection, without the port. No header
// is read: the caller writes those.
func peerHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// maxLoggedPath keeps a long path from making a long log line.
const maxLoggedPath = 256

// refusalLog hands refusals to report at a bounded rate, so that junk cannot
// flood the log, and counts what it left out.
func refusalLog(report func(method, path, peer, reason string, suppressed int), clock func() time.Time) func(*http.Request, string) {
	if clock == nil {
		clock = time.Now
	}
	var (
		mu         sync.Mutex
		lines      = bucket{burst: 10, rate: 1}
		suppressed int
	)
	return func(r *http.Request, reason string) {
		if report == nil {
			return
		}
		mu.Lock()
		if !lines.take(clock()) {
			suppressed++
			mu.Unlock()
			return
		}
		left := suppressed
		suppressed = 0
		mu.Unlock()
		path := r.URL.Path
		if len(path) > maxLoggedPath {
			path = path[:maxLoggedPath]
		}
		report(r.Method, path, peerHost(r), reason, left)
	}
}

// refuse answers with status, as the error object the JSON API promises under
// /api/.
func refuse(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	http.Error(w, msg, status)
}
