package config

import (
	"strings"
	"testing"
)

func TestWorkloadConfiguration(t *testing.T) {
	base := map[string]string{
		"AUTH_MODE": "access", "ACCESS_TEAM_DOMAIN": "example.cloudflareaccess.com", "ACCESS_AUD": "aud",
		"AUTH_WORKLOAD_AUDIENCE": "byge",
		"AUTH_WORKLOAD_ACCOUNTS": " system:serviceaccount:example:bot = bot:Bots , system:serviceaccount:example:other=other:others",
	}
	load := func(change map[string]string) (Config, error) {
		return FromEnv(func(k string) string {
			if v, ok := change[k]; ok {
				return v
			}
			return base[k]
		})
	}
	c, err := load(map[string]string{"AUTH_RESTRICTED_SERVICES": "bot, "})
	if err != nil {
		t.Fatal(err)
	}
	want := WorkloadAccount{Username: "system:serviceaccount:example:bot", Service: "bot", Group: "bots"}
	if len(c.AuthWorkloadAccounts) != 2 || c.AuthWorkloadAccounts[0] != want || len(c.AuthRestrictedService) != 1 {
		t.Errorf("config = %+v %+v", c.AuthWorkloadAccounts, c.AuthRestrictedService)
	}
	settings := map[string]string{}
	for _, s := range c.Settings() {
		settings[s.Name] = s.Value
	}
	if !strings.Contains(settings["AUTH_WORKLOAD_ACCOUNTS"], "example:bot=bot:bots") || settings["AUTH_RESTRICTED_SERVICES"] != "bot" {
		t.Errorf("report = %v", settings)
	}

	for name, change := range map[string]map[string]string{
		"a group left behind after the header": {"AUTH_SERVICE_GROUP": "service"},
		"header and tokens together":           {"AUTH_SERVICE_HEADER": "X-S", "AUTH_SERVICE_GROUP": "service", "AUTH_RESTRICTED_SERVICES": LegacyService},
	} {
		if _, err := load(change); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	account := func(v string) map[string]string { return map[string]string{"AUTH_WORKLOAD_ACCOUNTS": v} }
	for name, change := range map[string]map[string]string{
		"no audience":      {"AUTH_WORKLOAD_AUDIENCE": ""},
		"no accounts":      {"AUTH_WORKLOAD_ACCOUNTS": ""},
		"not access mode":  {"AUTH_MODE": "proxy"},
		"header, no group": {"AUTH_SERVICE_HEADER": "X-S"},
		"not a sa":         account("ada=bot:bots"),
		"no group":         account("system:serviceaccount:a:b=bot"),
		"empty group":      account("system:serviceaccount:a:b=bot:"),
		"bad name":         account("system:serviceaccount:a:b=Bot:bots"),
		"listed twice":     account("system:serviceaccount:a:b=x:y,system:serviceaccount:a:b=z:y"),
		"restricts nobody": {"AUTH_RESTRICTED_SERVICES": "bto"},
		"header not on":    {"AUTH_RESTRICTED_SERVICES": LegacyService},
	} {
		if _, err := load(change); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
