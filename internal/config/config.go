// Package config reads the process configuration from environment variables.
// It is the only package that looks at the environment.
package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the effective configuration of one byge process.
//
// The `env` tag names the variable a field is read from. It is what Settings
// walks for `byge doctor`, so a field without one is a field the doctor does
// not report; a test asserts that every tag names a variable FromEnv actually
// reads. `secret` marks a value that must not be printed: true masks it, url
// keeps the address and takes out the password.
//
// docs/configuration.md is generated from this struct: the tags give the
// variable names, the trailing comments give the Notes column, the comments above
// a group give the paragraph in front of its table, and the blank lines decide
// where one table ends. Adding a field here is therefore all it takes to
// document one, and a test fails when the page and the struct disagree.
//
//go:generate go test . -run TestConfigurationReferenceIsCurrent -update
type Config struct {
	// Where the server listens. `LISTEN_ADDR` is a whole address, so it is also
	// how you bind one interface instead of every one of them.
	ListenAddr string `env:"LISTEN_ADDR"` // wins over `SERVER_PORT` when set
	ServerPort string `env:"SERVER_PORT"` // the port, unless `LISTEN_ADDR` names one

	// Which store holds the boards and how to reach it. The `DB_*` variables build
	// a Postgres connection string and are read for that backend only;
	// `STORAGE=memory` keeps the boards in the process and loses them on exit.
	Storage     string `env:"STORAGE"`                   // postgres | sqlite | memory
	DatabaseURL string `env:"DATABASE_URL" secret:"url"` // a full DSN; wins over every `DB_*` variable
	DBUser      string `env:"DB_USER"`
	DBPass      string `env:"DB_PASS" secret:"true"`
	DBHost      string `env:"DB_HOST"`
	DBPort      string `env:"DB_PORT"`
	DBName      string `env:"DB_NAME"`
	DBSSLMode   string `env:"DB_SSLMODE"`  // disable, require, verify-full, as libpq spells them
	SQLitePath  string `env:"SQLITE_PATH"` // `STORAGE=sqlite` only; the image has a volume at /data

	// Who is making the request. See docs/adr/0005 for why proxy and access are
	// not interchangeable, and why none is a defensible default.
	AuthMode           string `env:"AUTH_MODE"`            // none takes every request as anonymous
	AuthHeader         string `env:"AUTH_HEADER"`          // the header read in proxy mode
	AccessTeamDomain   string `env:"ACCESS_TEAM_DOMAIN"`   // e.g. team.cloudflareaccess.com
	AccessAudience     string `env:"ACCESS_AUD"`           // the Access application's AUD tag
	AuthRequired       bool   `env:"AUTH_REQUIRED"`        // true: a request with no identity is refused rather than served
	AuthBootstrapOwner string `env:"AUTH_BOOTSTRAP_OWNER"` // an address: the only caller who may claim a board that has no owner, and who sees an ownerless board meanwhile; lowercased on read
	// Where the caller's groups come from, so that a board can be granted a
	// role on a group the identity provider keeps rather than one kept here.
	// Both are empty by default: a deployment that sets neither has only the
	// groups in its own database, which is the setup that needs nothing
	// configured anywhere else.
	//
	// `AUTH_GROUPS_HEADER` is read in proxy mode and holds one
	// comma-separated list. It is worth only as much as the proxy in front of
	// the port: a caller that reaches the port another way sets its own. That
	// was already true of `AUTH_HEADER`, but an address decided whose name
	// went on a card and a group decides who may write.
	AuthGroupsHeader string `env:"AUTH_GROUPS_HEADER"` // proxy mode only, one comma-separated list; trusted only as far as the proxy in front of the port
	// `ACCESS_GROUPS_CLAIM` is the claim read in access mode. Inside a signed
	// assertion, so a caller cannot choose its own.
	AccessGroupsClaim string `env:"ACCESS_GROUPS_CLAIM"` // access mode only; empty means the claim named groups, where Cloudflare puts them unless the connection maps them elsewhere

	// A service identity for a trusted in-cluster caller that cannot carry a
	// Cloudflare assertion, read in access mode. See docs/adr/0005 for the
	// trust basis: a header is a claim by whatever wrote it, and is sound only
	// where the port is unreachable except through the thing that sets it. The
	// network policy in front of this port already guarantees that, which is the
	// same basis proxy mode documents for its own header. Both empty by
	// default: a deployment that sets neither has no service identity and the
	// branch is inert, exactly like AUTH_BOOTSTRAP_OWNER.
	AuthServiceHeader string `env:"AUTH_SERVICE_HEADER"` // access mode only; the header whose mere presence marks a request as the service caller, set only by a network-isolated in-cluster caller
	AuthServiceGroup  string `env:"AUTH_SERVICE_GROUP"`  // the idp group name that caller is treated as holding, so the owner can grant it through the access page; lowercased on read

	// Pods in the same Kubernetes cluster, each proving who it is with its own
	// short-lived service account token in `X-Workload-Token`; see
	// docs/adr/0014. Access mode only. The audience and the accounts are set
	// together or not at all, and with neither the header is not read.
	AuthWorkloadAudience  string            `env:"AUTH_WORKLOAD_AUDIENCE"`   // the audience the pods' tokens are projected with, e.g. byge
	AuthWorkloadAccounts  []WorkloadAccount `env:"AUTH_WORKLOAD_ACCOUNTS"`   // allow list, comma-separated `system:serviceaccount:<namespace>:<account>=<service>:<group>`
	AuthWorkloadOwnFile   string            `env:"AUTH_WORKLOAD_TOKEN_FILE"` // this app's own service account token for the TokenReview, read on every review; empty means the file named token where a pod's service account is mounted
	AuthWorkloadCAFile    string            `env:"AUTH_WORKLOAD_CA_FILE"`    // the cluster CA the API server is verified with, read on start; empty means ca.crt in that same directory
	AuthRestrictedService []string          `env:"AUTH_RESTRICTED_SERVICES"` // comma-separated service names that may not delete anything or administer a board

	// Who the board says may see it, as a mail address list: `Ada Lovelace
	// <ada@example.com>, grace@example.com`. Shown in the app bar and nowhere
	// else. This is a copy of a list kept somewhere else, so one address per
	// person is what reads well, and the sign-in in front of the board is what
	// the copy has to agree with.
	//
	// It is drawn only for a caller the board identified. In `access` mode that
	// means a verified assertion; in `proxy` mode it means a header, which
	// anything that can reach the port can set, so a port reachable any other
	// way wants `AUTH_REQUIRED` as well.
	Viewers []Viewer `env:"AUTH_VIEWERS"` // displayed, never enforced: the board admits whoever the sign-in admits

	// Who has a picture instead of initials, as address=github-login pairs. Unset
	// means initials and no outbound request; docs/adr/0008 has why the server
	// fetches the picture rather than the browser.
	Avatars map[string]string `env:"AVATARS"` // a pair that is not a pair is refused on start, not skipped

	// Where the scheduler puts snapshots and how often. Neither a directory nor a
	// bucket means no schedule, and `byge export` is then the only way a
	// snapshot gets taken.
	BackupInterval   time.Duration `env:"BACKUP_INTERVAL"`                 // 0 turns the schedule off; under a minute is refused
	BackupKeep       int           `env:"BACKUP_KEEP"`                     // 0 keeps every snapshot; the rest go after a successful write
	BackupDir        string        `env:"BACKUP_DIR"`                      // a directory on a volume that outlives the container
	BackupS3Bucket   string        `env:"BACKUP_S3_BUCKET"`                // the other target; set one of the two, not both
	BackupS3Prefix   string        `env:"BACKUP_S3_PREFIX"`                // normalised to end in /, so one bucket can hold several boards
	BackupS3Region   string        `env:"BACKUP_S3_REGION"`                // or `AWS_REGION`; required with a bucket, it is part of the signature
	BackupS3Endpoint string        `env:"BACKUP_S3_ENDPOINT" secret:"url"` // empty for AWS; anything else is addressed path-style

	// The usual AWS names, so a deployment that already injects credentials for
	// something else does not need a second set under our own names.
	AWSAccessKeyID     string `env:"AWS_ACCESS_KEY_ID"`                   // required with a bucket: there is no credential chain
	AWSSecretAccessKey string `env:"AWS_SECRET_ACCESS_KEY" secret:"true"` // required with a bucket
	AWSSessionToken    string `env:"AWS_SESSION_TOKEN" secret:"true"`     // only for temporary credentials

	// What the process does on start, and how much it says while it runs.
	AutoMigrate bool   `env:"AUTO_MIGRATE"` // false: run `byge migrate` yourself
	LogLevel    string `env:"LOG_LEVEL"`    // debug | info | warn | error
	LogFormat   string `env:"LOG_FORMAT"`   // text | json
}

// WorkloadAccount is one entry of AUTH_WORKLOAD_ACCOUNTS.
type WorkloadAccount struct {
	Username string
	Service  string
	Group    string
}

// LegacyService is the name the AUTH_SERVICE_HEADER caller has, which
// AUTH_RESTRICTED_SERVICES may name. identity.ServiceCaller is the same name;
// a test in cmd/byge holds the two together.
const LegacyService = "aemtli"

// Storage backends accepted by STORAGE.
const (
	StoragePostgres = "postgres"
	StorageSQLite   = "sqlite"
	StorageMemory   = "memory"
)

// Authentication modes accepted by AUTH_MODE.
const (
	AuthNone   = "none"
	AuthProxy  = "proxy"
	AuthAccess = "access"
)

// The image declares VOLUME ["/data"] for this file, so mounting something
// there is the whole of the setup SQLite needs.
const defaultSQLitePath = "/data/kanban.db"

// Lookup returns the value of an environment variable; the empty string means
// unset. os.Getenv satisfies it.
type Lookup func(key string) string

// FromEnv builds a Config from the environment. Unset variables take their
// defaults; invalid values are reported with the variable name.
func FromEnv(get Lookup) (Config, error) {
	if get == nil {
		get = os.Getenv
	}
	env := func(key, def string) string {
		if v := strings.TrimSpace(get(key)); v != "" {
			return v
		}
		return def
	}
	c := Config{
		ListenAddr:  env("LISTEN_ADDR", ""),
		ServerPort:  env("SERVER_PORT", "17808"),
		Storage:     strings.ToLower(env("STORAGE", StoragePostgres)),
		DatabaseURL: env("DATABASE_URL", ""),
		DBUser:      env("DB_USER", "user"),
		DBPass:      env("DB_PASS", "password"),
		DBHost:      env("DB_HOST", "postgres"),
		DBPort:      env("DB_PORT", "5432"),
		DBName:      env("DB_NAME", "kanban"),
		DBSSLMode:   env("DB_SSLMODE", "disable"),
		SQLitePath:  env("SQLITE_PATH", defaultSQLitePath),

		AuthMode:           strings.ToLower(env("AUTH_MODE", AuthNone)),
		AuthHeader:         env("AUTH_HEADER", "X-Forwarded-Email"),
		AuthBootstrapOwner: strings.ToLower(env("AUTH_BOOTSTRAP_OWNER", "")),
		AccessTeamDomain:   strings.TrimSuffix(strings.TrimPrefix(env("ACCESS_TEAM_DOMAIN", ""), "https://"), "/"),
		AccessAudience:     env("ACCESS_AUD", ""),
		AuthGroupsHeader:   env("AUTH_GROUPS_HEADER", ""),
		AccessGroupsClaim:  env("ACCESS_GROUPS_CLAIM", ""),
		AuthServiceHeader:  env("AUTH_SERVICE_HEADER", ""),
		AuthServiceGroup:   strings.ToLower(env("AUTH_SERVICE_GROUP", "")),

		AuthWorkloadAudience:  env("AUTH_WORKLOAD_AUDIENCE", ""),
		AuthWorkloadOwnFile:   env("AUTH_WORKLOAD_TOKEN_FILE", ""),
		AuthWorkloadCAFile:    env("AUTH_WORKLOAD_CA_FILE", ""),
		AuthRestrictedService: splitList(env("AUTH_RESTRICTED_SERVICES", "")),

		LogLevel:  strings.ToLower(env("LOG_LEVEL", "info")),
		LogFormat: strings.ToLower(env("LOG_FORMAT", "text")),

		BackupDir:          env("BACKUP_DIR", ""),
		BackupS3Bucket:     env("BACKUP_S3_BUCKET", ""),
		BackupS3Prefix:     env("BACKUP_S3_PREFIX", ""),
		BackupS3Region:     env("BACKUP_S3_REGION", env("AWS_REGION", "")),
		BackupS3Endpoint:   strings.TrimSuffix(env("BACKUP_S3_ENDPOINT", ""), "/"),
		AWSAccessKeyID:     env("AWS_ACCESS_KEY_ID", ""),
		AWSSecretAccessKey: env("AWS_SECRET_ACCESS_KEY", ""),
		AWSSessionToken:    env("AWS_SESSION_TOKEN", ""),
	}
	auto, err := strconv.ParseBool(env("AUTO_MIGRATE", "true"))
	if err != nil {
		return c, fmt.Errorf("AUTO_MIGRATE: %w", err)
	}
	c.AutoMigrate = auto
	required, err := strconv.ParseBool(env("AUTH_REQUIRED", "false"))
	if err != nil {
		return c, fmt.Errorf("AUTH_REQUIRED: %w", err)
	}
	c.AuthRequired = required
	interval, err := time.ParseDuration(env("BACKUP_INTERVAL", "24h"))
	if err != nil {
		return c, fmt.Errorf("BACKUP_INTERVAL: %w (a number needs a unit, as in 24h or 30m)", err)
	}
	c.BackupInterval = interval
	keep, err := strconv.Atoi(env("BACKUP_KEEP", "7"))
	if err != nil {
		return c, fmt.Errorf("BACKUP_KEEP: %w", err)
	}
	c.BackupKeep = keep
	// A prefix names a folder, and every caller of it joins with no separator.
	if c.BackupS3Prefix != "" && !strings.HasSuffix(c.BackupS3Prefix, "/") {
		c.BackupS3Prefix += "/"
	}
	avatars, err := parseAvatars(env("AVATARS", ""))
	if err != nil {
		return c, err
	}
	c.Avatars = avatars
	accounts, err := parseWorkloadAccounts(env("AUTH_WORKLOAD_ACCOUNTS", ""))
	if err != nil {
		return c, err
	}
	c.AuthWorkloadAccounts = accounts
	viewers, err := parseViewers(env("AUTH_VIEWERS", ""))
	if err != nil {
		return c, err
	}
	c.Viewers = viewers
	return c, c.Validate()
}

// parseAvatars reads "somebody@example.com=their-login, other@example.com=theirs"
// into a map. A GitHub noreply address carries the login after the plus sign, so
// for those the pair is a copy of two things that are already on screen.
//
// A wrong pair is an error rather than a pair that is skipped: a picture that
// never appears is the kind of thing nobody investigates, and the process would
// otherwise be the only place that knows why.
func parseAvatars(spec string) (map[string]string, error) {
	if spec == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(spec, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		addr, login, ok := strings.Cut(pair, "=")
		addr, login = strings.ToLower(strings.TrimSpace(addr)), strings.TrimSpace(login)
		if !ok || addr == "" || login == "" {
			return nil, fmt.Errorf("AVATARS: %q is not an address=login pair", pair)
		}
		if !isGitHubLogin(login) {
			return nil, fmt.Errorf("AVATARS: %q is not a GitHub login", login)
		}
		out[addr] = login
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// Viewer is one person on the roster AUTH_VIEWERS names. Name is what the
// deployment wrote down, empty when it wrote only an address.
type Viewer struct {
	Email string
	Name  string
}

// splitList reads a comma-separated list, dropping blanks.
func splitList(spec string) []string {
	var out []string
	for _, v := range strings.Split(spec, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// parseWorkloadAccounts reads "system:serviceaccount:ns:account=service:group"
// pairs. A wrong or repeated entry is refused on start: skipping it would leave
// a pod locked out, or in as somebody else, with nothing saying why.
func parseWorkloadAccounts(spec string) ([]WorkloadAccount, error) {
	var out []WorkloadAccount
	seen := map[string]bool{}
	for _, entry := range splitList(spec) {
		user, rest, ok := strings.Cut(entry, "=")
		service, group, ok2 := strings.Cut(rest, ":")
		user, service = strings.TrimSpace(user), strings.TrimSpace(service)
		group = strings.ToLower(strings.TrimSpace(group))
		parts := strings.Split(user, ":")
		if !ok || !ok2 || group == "" || !isServiceName(service) ||
			len(parts) != 4 || parts[0] != "system" || parts[1] != "serviceaccount" || parts[2] == "" || parts[3] == "" {
			return nil, fmt.Errorf("AUTH_WORKLOAD_ACCOUNTS: %q is not system:serviceaccount:<namespace>:<account>=<service>:<group>, with a service name of lower-case letters, digits and hyphens", entry)
		}
		if seen[user] {
			return nil, fmt.Errorf("AUTH_WORKLOAD_ACCOUNTS: %s is listed twice", user)
		}
		seen[user] = true
		out = append(out, WorkloadAccount{Username: user, Service: service, Group: group})
	}
	return out, nil
}

// isServiceName keeps a name to what reads well after "service:".
func isServiceName(s string) bool {
	return s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

// parseViewers reads AUTH_VIEWERS as a mail address list, which is the format
// it already looks like: `Ada Lovelace <ada@example.com>, grace@example.com`.
// The standard parser rather than a comma split of our own, so a name with a
// comma in it is quoted and survives, and an address that is not one is refused
// here instead of being drawn as a row nobody can explain.
//
// A refusal on start, like the avatars above: a roster that silently dropped
// somebody would be a page saying the wrong thing about who can read the board,
// which is worse than a process that will not start.
func parseViewers(spec string) ([]Viewer, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	addrs, err := mail.ParseAddressList(spec)
	if err != nil {
		return nil, fmt.Errorf("AUTH_VIEWERS: %w (want `Name <addr>, addr`)", err)
	}
	out := make([]Viewer, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, Viewer{Email: strings.ToLower(a.Address), Name: a.Name})
	}
	return out, nil
}

// isGitHubLogin reports whether s is shaped like a GitHub account name: up to 39
// letters, digits or single hyphens. It is checked here because the login ends
// up in a URL this process fetches.
func isGitHubLogin(s string) bool {
	if s == "" || len(s) > 39 || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") || strings.Contains(s, "--") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

// Validate reports the first invalid field.
func (c Config) Validate() error {
	switch c.Storage {
	case StoragePostgres, StorageSQLite, StorageMemory:
	default:
		return fmt.Errorf("STORAGE: unknown backend %q (want postgres, sqlite or memory)", c.Storage)
	}
	if _, err := c.SlogLevel(); err != nil {
		return err
	}
	switch c.LogFormat {
	case "text", "json":
	default:
		return fmt.Errorf("LOG_FORMAT: unknown format %q (want text or json)", c.LogFormat)
	}
	switch c.AuthMode {
	case AuthNone, AuthProxy:
	case AuthAccess:
		// Both are load-bearing. Without the team domain there is nowhere
		// to fetch signing keys; without the audience, a token minted for
		// any other application on the same team would be accepted here.
		if c.AccessTeamDomain == "" {
			return fmt.Errorf("ACCESS_TEAM_DOMAIN: required when AUTH_MODE is %q", AuthAccess)
		}
		if c.AccessAudience == "" {
			return fmt.Errorf("ACCESS_AUD: required when AUTH_MODE is %q", AuthAccess)
		}
	default:
		return fmt.Errorf("AUTH_MODE: unknown mode %q (want none, proxy or access)", c.AuthMode)
	}
	if c.AuthMode == AuthProxy && c.AuthHeader == "" {
		return fmt.Errorf("AUTH_HEADER: required when AUTH_MODE is %q", AuthProxy)
	}
	// The service identity needs both halves: a header with no group marks the
	// caller but gives it no principal to be granted, and a group with no
	// header is a principal nothing can ever present. Refused on start, like
	// the backup-target guards, rather than discovered as a silent no-op.
	// With workload tokens configured, a group left behind after the header was
	// removed is allowed: turning the header off is one variable, not two.
	leftover := c.AuthServiceHeader == "" && len(c.AuthWorkloadAccounts) > 0
	if (c.AuthServiceHeader == "") != (c.AuthServiceGroup == "") && !leftover {
		return fmt.Errorf("AUTH_SERVICE_HEADER and AUTH_SERVICE_GROUP: set both or neither; a header with no group grants nothing, and a group with no header can never be presented")
	}
	// The service header is read only in access mode, so setting it under none
	// or proxy is a knob that turns nothing. Refused on start. (Proxy mode
	// carries a group through AUTH_GROUPS_HEADER instead.)
	if c.AuthServiceHeader != "" && c.AuthMode != AuthAccess {
		return fmt.Errorf("AUTH_SERVICE_HEADER: read only when AUTH_MODE is %q; in %q it turns nothing", AuthAccess, c.AuthMode)
	}
	if err := c.validateWorkload(); err != nil {
		return err
	}
	// Nothing can be identified in none mode, so requiring an identity there
	// would refuse every request including the operator's. Refused on start
	// rather than at the first request, where it would look like an outage.
	if c.AuthRequired && c.AuthMode == AuthNone {
		return fmt.Errorf("AUTH_REQUIRED: needs AUTH_MODE %q or %q; in %q nobody is ever identified", AuthProxy, AuthAccess, AuthNone)
	}
	// A roster on a board that has no sign-in in front of it names the people
	// who may read something everybody can already read. Refused for the same
	// reason as the line above: the page would be stating something untrue.
	if len(c.Viewers) > 0 && c.AuthMode == AuthNone {
		return fmt.Errorf("AUTH_VIEWERS: needs AUTH_MODE %q or %q; in %q the board is open to whoever reaches it", AuthProxy, AuthAccess, AuthNone)
	}
	if c.ListenAddr == "" {
		if _, err := strconv.Atoi(c.ServerPort); err != nil {
			return fmt.Errorf("SERVER_PORT: %q is not a port", c.ServerPort)
		}
	} else if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		return fmt.Errorf("LISTEN_ADDR: %w", err)
	}
	return c.validateBackup()
}

// validateWorkload refuses half a workload-token setup, and a restriction that
// names nobody: a typo there would leave the service it meant unrestricted.
func (c Config) validateWorkload() error {
	on := c.AuthWorkloadAudience != ""
	if on != (len(c.AuthWorkloadAccounts) > 0) {
		return fmt.Errorf("AUTH_WORKLOAD_AUDIENCE and AUTH_WORKLOAD_ACCOUNTS: set both or neither")
	}
	if on && c.AuthMode != AuthAccess {
		return fmt.Errorf("AUTH_WORKLOAD_AUDIENCE: read only when AUTH_MODE is %q; in %q it turns nothing", AuthAccess, c.AuthMode)
	}
	for _, name := range c.AuthRestrictedService {
		known := name == LegacyService && c.AuthServiceHeader != ""
		for _, a := range c.AuthWorkloadAccounts {
			known = known || a.Service == name
		}
		if !known {
			return fmt.Errorf("AUTH_RESTRICTED_SERVICES: %q is no configured service", name)
		}
	}
	return nil
}

// minBackupInterval is the shortest schedule that is not a mistake. Every
// snapshot reads every board, so a minute is already generous.
const minBackupInterval = time.Minute

// BackupScheduled reports whether serve should run the snapshot schedule: a
// target and an interval. A target with BACKUP_INTERVAL=0 is a schedule that
// has been turned off without taking the configuration apart.
func (c Config) BackupScheduled() bool {
	return c.BackupInterval > 0 && (c.BackupDir != "" || c.BackupS3Bucket != "")
}

// validateBackup refuses a backup setup that cannot work: two targets at once,
// a bucket with no region or no credentials, an interval under a minute.
// Refused on start, where it is a message, rather than at the first run, where
// it is a backup that silently never happened.
func (c Config) validateBackup() error {
	if c.BackupDir != "" && c.BackupS3Bucket != "" {
		return fmt.Errorf("BACKUP_DIR and BACKUP_S3_BUCKET: set one, not both; two targets would need two retention policies and there is one BACKUP_KEEP")
	}
	if c.BackupKeep < 0 {
		return fmt.Errorf("BACKUP_KEEP: %d is negative; 0 keeps every snapshot", c.BackupKeep)
	}
	if c.BackupInterval < 0 {
		return fmt.Errorf("BACKUP_INTERVAL: %s is negative; 0 disables the schedule", c.BackupInterval)
	}
	if c.BackupInterval > 0 && c.BackupInterval < minBackupInterval {
		return fmt.Errorf("BACKUP_INTERVAL: %s is shorter than %s", c.BackupInterval, minBackupInterval)
	}
	if c.BackupS3Bucket == "" {
		return nil
	}
	// Checked whether or not the schedule is on: a bucket named with no way to
	// reach it is a mistake either way, and it is cheaper to find here than at
	// midnight.
	if c.BackupS3Region == "" {
		return fmt.Errorf("BACKUP_S3_REGION: required with BACKUP_S3_BUCKET; it is part of the request signature, and S3-compatible servers that ignore it still want one")
	}
	if c.AWSAccessKeyID == "" || c.AWSSecretAccessKey == "" {
		return fmt.Errorf("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY: required with BACKUP_S3_BUCKET")
	}
	if !isSafeKeyPrefix(c.BackupS3Prefix) {
		return fmt.Errorf("BACKUP_S3_PREFIX: %q; use letters, digits, dots, dashes, underscores and slashes, and do not start with one", c.BackupS3Prefix)
	}
	// Every refusal below redacts the value it names. This is the one setting
	// that is a URL a person writes by hand, so it is the one that arrives with
	// a password in it, and the refusal goes to stderr and into a doctor report
	// that gets pasted into an issue. The `secret:"url"` tag covers the report's
	// own listing of it; these cover the messages.
	if c.BackupS3Endpoint != "" {
		u, err := url.Parse(c.BackupS3Endpoint)
		if err != nil {
			// Not wrapped: url.Parse puts the whole value it was given into its
			// error, so %w prints the password the other branches take out.
			// A value that will not parse has nothing safe left to quote.
			return fmt.Errorf("BACKUP_S3_ENDPOINT: not a URL")
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("BACKUP_S3_ENDPOINT: %q is not an http or https URL", redactURL(c.BackupS3Endpoint))
		}
		// A gateway may sit under a path, and that path is signed along with the
		// key, so it is held to the same characters for the same reason.
		if !isSafeKeyPrefix(strings.TrimPrefix(strings.TrimSuffix(u.Path, "/"), "/")) {
			return fmt.Errorf("BACKUP_S3_ENDPOINT: path %q; use letters, digits, dots, dashes, underscores and slashes", u.Path)
		}
		if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			// Redacted on the way out: this is the branch a URL with a
			// password in it takes, and the message goes to stderr and into
			// the doctor report.
			return fmt.Errorf("BACKUP_S3_ENDPOINT: %q; a scheme, a host and at most a path, no query, fragment or credentials", redactURL(c.BackupS3Endpoint))
		}
	}
	return nil
}

// isSafeKeyPrefix keeps the prefix to characters that need no escaping in a
// signed request, so the canonical form of a URL and the URL that is sent are
// the same string.
func isSafeKeyPrefix(prefix string) bool {
	if strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "//") || strings.Contains(prefix, "..") {
		return false
	}
	for _, r := range prefix {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '/':
		default:
			return false
		}
	}
	return true
}

// Addr is the address the HTTP server listens on.
func (c Config) Addr() string {
	if c.ListenAddr != "" {
		return c.ListenAddr
	}
	return ":" + c.ServerPort
}

// DSN is the Postgres connection string.
func (c Config) DSN() string {
	if c.DatabaseURL != "" {
		return c.DatabaseURL
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(c.DBUser, c.DBPass),
		Host:     net.JoinHostPort(c.DBHost, c.DBPort),
		Path:     "/" + c.DBName,
		RawQuery: "sslmode=" + url.QueryEscape(c.DBSSLMode),
	}
	return u.String()
}

// SlogLevel maps LogLevel to slog.
func (c Config) SlogLevel() (slog.Level, error) {
	switch c.LogLevel {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("LOG_LEVEL: unknown level %q", c.LogLevel)
}

// Logger builds the process logger for this configuration.
func (c Config) Logger(w interface{ Write([]byte) (int, error) }) *slog.Logger {
	level, _ := c.SlogLevel()
	opts := &slog.HandlerOptions{Level: level}
	if c.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// AccessIssuer is the iss claim Cloudflare puts on assertions for this team.
func (c Config) AccessIssuer() string { return "https://" + c.AccessTeamDomain }

// AccessCertsURL is where the team's signing keys are published.
func (c Config) AccessCertsURL() string {
	return c.AccessIssuer() + "/cdn-cgi/access/certs"
}
