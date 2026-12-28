package main

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"byge/internal/config"
	"byge/internal/identity"
)

func TestWorkloadVerifierFromConfig(t *testing.T) {
	if config.LegacyService != identity.ServiceCaller {
		t.Errorf("config names the header caller %q and identity %q", config.LegacyService, identity.ServiceCaller)
	}
	if v, err := workloadVerifier(config.Config{}); v != nil || err != nil {
		t.Errorf("unconfigured: %v %v", v, err)
	}

	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	dir := t.TempDir()
	ca, own := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	for path, body := range map[string][]byte{
		ca:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		own: []byte("own"),
	} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Config{
		AuthWorkloadAudience: "byge", AuthWorkloadCAFile: ca, AuthWorkloadOwnFile: own,
		AuthWorkloadAccounts: []config.WorkloadAccount{{Username: "system:serviceaccount:a:b", Service: "b", Group: "g"}},
	}
	v, err := workloadVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if v.APIURL != "https://kubernetes.default.svc" || len(v.Accounts) != 1 {
		t.Errorf("verifier = %+v", v)
	}
	if got := serviceGroup(cfg); got != "g" {
		t.Errorf("serviceGroup = %q", got)
	}
	cfg.AuthServiceHeader, cfg.AuthServiceGroup = "X-S", "old"
	if got := serviceGroup(cfg); got != "old" {
		t.Errorf("serviceGroup with the header = %q", got)
	}

	// Half a setup stops the process.
	code := run(t.Context(), []string{"serve"}, env(map[string]string{
		"STORAGE": "memory", "AUTH_MODE": "access", "ACCESS_TEAM_DOMAIN": "example.cloudflareaccess.com", "ACCESS_AUD": "a",
		"AUTH_WORKLOAD_AUDIENCE": "byge", "AUTH_WORKLOAD_ACCOUNTS": "system:serviceaccount:a:b=b:g",
		"AUTH_WORKLOAD_CA_FILE": filepath.Join(dir, "missing"), "AUTH_WORKLOAD_TOKEN_FILE": own,
		"LISTEN_ADDR": "127.0.0.1:0",
	}), io.Discard, io.Discard)
	if code == 0 {
		t.Error("started with no cluster CA")
	}
}
