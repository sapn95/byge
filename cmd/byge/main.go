// Command byge runs the board. With no arguments it serves HTTP, so the
// Docker CMD and existing deployments keep working.
//
//	byge [serve]    run the HTTP server
//	byge migrate    apply pending schema migrations and exit
//	byge export     write a snapshot of every board as JSON
//	byge import     read a snapshot back in
//	byge doctor     print the configuration and check what it points at
//	byge version    print the version
package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	// The zone database, in the binary. A board's office hours are local hours,
	// and time.LoadLocation on a host without /usr/share/zoneinfo falls back to
	// UTC, which is a response-time badge that is an hour or two out and says
	// nothing about why. Half a megabyte to make the zone name mean what it
	// says wherever the binary runs.
	_ "time/tzdata"

	"byge/internal/api"
	"byge/internal/config"
	"byge/internal/identity"
	"byge/internal/service"
	"byge/internal/store"
	"byge/internal/store/memory"
	"byge/internal/store/postgres"
	"byge/internal/store/sqlite"
	"byge/internal/web"
)

// Set with -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "dev"
	commit  = "unknown"
)

// notifyListening is called with the bound address once serve is listening.
// Tests use it to find the port.
var notifyListening = func(addr net.Addr) {}

// main is the process. Everything it needs comes in as an argument so that run
// below can be called from a test with its own environment and its own writers.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// usage prints the commands and the flags.
func usage(w io.Writer) {
	_, _ = io.WriteString(w, `usage: byge [serve|migrate|export|import|doctor|version|help]
  serve                     run the HTTP server (default)
  migrate                   apply pending schema migrations and exit
  export [-o file]          write a snapshot of every board to stdout or a file
  import [-replace] [file]  read a snapshot back in, from stdin or a file
                            -dry-run checks the file and writes nothing
  doctor [-timeout 10s]     print the configuration and check the store, the
                            identity provider and the backup target
  version                   print the version
Configuration is read from the environment; see docs/architecture.md.
`)
}

// run dispatches one command and returns the exit code. The environment, the
// arguments and both output streams are parameters, which is what makes every
// command testable without a subprocess.
func run(ctx context.Context, args []string, getenv config.Lookup, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "byge %s (%s, %s)\n", version, commit, runtime.Version())
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	case "doctor":
		// Ahead of the configuration and the store on purpose: a configuration
		// that does not validate is the thing doctor is there to print, and
		// AUTO_MIGRATE must not turn a diagnostic into a write.
		return doctorCmd(ctx, args[1:], getenv, stdout, stderr)
	case "serve", "migrate", "export", "import":
	default:
		_, _ = fmt.Fprintf(stderr, "byge: unknown command %q\n", cmd)
		usage(stderr)
		return 2
	}

	cfg, err := config.FromEnv(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "byge: configuration: %v\n", err)
		return 2
	}
	log := cfg.Logger(stderr)

	st, err := openStore(cfg)
	if err != nil {
		log.Error("open store", "storage", cfg.Storage, "err", cfg.Scrub(err))
		return 1
	}
	defer func() { _ = st.Close() }()

	if cmd == "migrate" || cfg.AutoMigrate {
		if err := st.Migrate(ctx); err != nil {
			log.Error("migrate", "storage", cfg.Storage, "err", cfg.Scrub(err))
			return 1
		}
		log.Info("schema up to date", "storage", cfg.Storage)
	}
	switch cmd {
	case "migrate":
		return 0
	case "export":
		return exportCmd(ctx, st, args[1:], stdout, stderr)
	case "import":
		return importCmd(ctx, st, args[1:], stdout, stderr)
	}
	return serve(ctx, cfg, st, log)
}

// openStore builds the store the configuration names, and is the only place
// that knows all three backends exist.
func openStore(cfg config.Config) (store.Store, error) {
	switch cfg.Storage {
	case config.StorageMemory:
		return memory.New(), nil
	case config.StoragePostgres:
		return postgres.Open(cfg.DSN())
	case config.StorageSQLite:
		return sqlite.Open(cfg.SQLitePath)
	}
	return nil, fmt.Errorf("unknown storage %q", cfg.Storage)
}

// serve runs the HTTP server until the context is cancelled, then gives
// in-flight requests a moment to finish before returning.
func serve(ctx context.Context, cfg config.Config, st store.Store, log *slog.Logger) int {
	svc := service.New(st, service.WithBootstrapOwner(cfg.AuthBootstrapOwner),
		service.WithProxyIdentity(cfg.AuthMode == config.AuthProxy))
	boards, err := svc.EnsureDefaultBoard(ctx)
	if err != nil {
		log.Error("prepare default board", "err", err)
		return 1
	}
	log.Info("boards ready", "count", len(boards))

	waitForBackups, err := startBackups(ctx, cfg, st, log)
	if err != nil {
		log.Error("backup target", "err", err)
		return 1
	}
	defer waitForBackups()

	workload, err := workloadVerifier(cfg)
	if err != nil {
		log.Error("workload tokens", "err", err)
		return 1
	}

	// One handler tree: the pages, with the JSON API mounted under /api/v1/ and
	// wrapped in the same middleware, so both read identity from the same place.
	// This is the only package that imports both.
	srv := &http.Server{
		Handler: identityMiddleware(cfg, log, workload)(web.New(svc, st.Ping, log,
			web.WithBuild(version, commit), web.WithAvatars(cfg.Avatars),
			web.WithViewers(viewers(cfg)), web.WithServiceGroup(serviceGroup(cfg)),
			web.WithAPI(api.New(svc, log)))),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	ln, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		log.Error("listen", "addr", cfg.Addr(), "err", err)
		return 1
	}
	log.Info("server started", "addr", ln.Addr().String(), "version", version, "storage", cfg.Storage)
	notifyListening(ln.Addr())

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("serve", "err", err)
			return 1
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Error("shutdown", "err", err)
			return 1
		}
	}
	return 0
}

// kubernetesAPI is where a pod reaches its own API server.
const kubernetesAPI = "https://kubernetes.default.svc"

// serviceAccountDir is where Kubernetes mounts a pod's own token and the CA.
const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

// workloadVerifier builds the TokenReview client, or nil when workload tokens
// are not configured.
func workloadVerifier(cfg config.Config) (*identity.WorkloadVerifier, error) {
	if cfg.AuthWorkloadAudience == "" {
		return nil, nil
	}
	accounts := make([]identity.WorkloadAccount, 0, len(cfg.AuthWorkloadAccounts))
	for _, a := range cfg.AuthWorkloadAccounts {
		accounts = append(accounts, identity.WorkloadAccount(a))
	}
	return identity.NewWorkloadVerifier(kubernetesAPI, cfg.AuthWorkloadAudience,
		cmp.Or(cfg.AuthWorkloadOwnFile, serviceAccountDir+"token"),
		cmp.Or(cfg.AuthWorkloadCAFile, serviceAccountDir+"ca.crt"),
		accounts, cfg.AuthRestrictedService)
}

// serviceGroup is the group the access page suggests as a service's: the
// header caller's, else the first workload account's.
func serviceGroup(cfg config.Config) string {
	if cfg.AuthServiceHeader == "" && len(cfg.AuthWorkloadAccounts) > 0 {
		return cfg.AuthWorkloadAccounts[0].Group
	}
	return cfg.AuthServiceGroup
}

// identityMiddleware builds the request-identity layer from the configuration.
// In none mode it is a pass-through, so the board works with no identity
// provider at all and the rest of the app does not have to know the
// difference: every handler reads identity.FromContext and gets the zero user.
func identityMiddleware(cfg config.Config, log *slog.Logger, workload *identity.WorkloadVerifier) func(http.Handler) http.Handler {
	ic := identity.Config{
		Mode:         identity.Mode(cfg.AuthMode),
		Header:       cfg.AuthHeader,
		GroupsHeader: cfg.AuthGroupsHeader,
		Required:     cfg.AuthRequired,
	}
	if cfg.AuthMode == config.AuthAccess {
		ic.Verifier = &identity.AccessVerifier{
			CertsURL:    cfg.AccessCertsURL(),
			Audience:    cfg.AccessAudience,
			Issuer:      cfg.AccessIssuer(),
			GroupsClaim: cfg.AccessGroupsClaim,
		}
		// Logged rather than fatal: an assertion that fails to verify is
		// usually a key rotation or an expired session, and turning either
		// into an outage would be worse than serving the page anonymously.
		ic.OnError = func(err error) { log.Warn("access assertion rejected", "err", err) }
		// Set inside the access block only, so in every other mode
		// ic.ServiceHeader stays empty and the middleware branch is unreachable
		// there whatever the env var says.
		ic.ServiceHeader = cfg.AuthServiceHeader
		ic.ServiceGroup = cfg.AuthServiceGroup
		ic.RestrictedServices = cfg.AuthRestrictedService
		// Assigned only when there is one: a nil pointer in the interface
		// would read as configured.
		if workload != nil {
			ic.Workload = workload
			ic.OnRefusal = func(method, path, peer, reason string, suppressed int) {
				log.Warn("request refused", "method", method, "path", path, "peer", peer,
					"reason", reason, "suppressed", suppressed)
			}
			log.Info("workload tokens enabled", "accounts", len(cfg.AuthWorkloadAccounts))
		}
	}
	if cfg.AuthMode != config.AuthNone {
		anonymous := "served"
		if cfg.AuthRequired {
			anonymous = "refused"
		}
		log.Info("request identity enabled", "mode", cfg.AuthMode, "anonymous", anonymous)
	}
	return identity.Middleware(ic)
}

// viewers turns the configured roster into the shape the pages draw people in,
// so that a name on the roster and a name on a card are rendered by the same
// code. config does not import identity and this is the one place that needs
// both.
func viewers(cfg config.Config) []identity.User {
	out := make([]identity.User, 0, len(cfg.Viewers))
	for _, v := range cfg.Viewers {
		out = append(out, identity.User{Email: v.Email, Name: v.Name})
	}
	return out
}
