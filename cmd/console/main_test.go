package main

import (
	"slices"
	"strings"
	"testing"

	"tsunaro.io/tailnet-operator/internal/console"
)

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{"CONSOLE_URL": "https://console.example", "OIDC_ISSUER": "https://id.example",
		"OIDC_CLIENT_ID": "c", "OIDC_CLIENT_SECRET": "s", "OIDC_SCOPES": "openid profile,email  groups",
		"CONSOLE_ADMIN_GROUP": "admins", "CONSOLE_OPERATOR_URL": "https://op.operator.svc:8082",
		"CONSOLE_API_TOKEN_FILE":   "/var/run/secrets/tsunaro.io/console-api/token",
		"CONSOLE_OPERATOR_CA_FILE": "/var/run/secrets/tsunaro.io/console-api-ca/ca.crt"}
	cfg := configFromEnv(func(k string) string { return env[k] })
	if !slices.Equal(cfg.Scopes, []string{"openid", "profile", "email", "groups"}) || cfg.UserGroup != "" ||
		cfg.OperatorURL != env["CONSOLE_OPERATOR_URL"] || cfg.TokenFile != env["CONSOLE_API_TOKEN_FILE"] ||
		cfg.OperatorCAFile != env["CONSOLE_OPERATOR_CA_FILE"] {
		t.Fatalf("config %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.AuditDir != "" || cfg.FourEyes {
		t.Fatal("access management on without CONSOLE_AUDIT_DIR")
	}
	env["CONSOLE_FOUR_EYES"] = "true"
	if err := configFromEnv(func(k string) string { return env[k] }).Validate(); err == nil {
		t.Fatal("four-eyes accepted without access management")
	}
	env["CONSOLE_AUDIT_DIR"] = "/var/lib/tsunaro-console"
	cfg = configFromEnv(func(k string) string { return env[k] })
	if err := cfg.Validate(); err == nil {
		t.Fatal("audit directory accepted without its anchor")
	}
	env["CONSOLE_AUDIT_ANCHOR"], env["POD_NAMESPACE"] = "tsunaro-console-audit", "tsunaro-system"
	cfg = configFromEnv(func(k string) string { return env[k] })
	if err := cfg.Validate(); err != nil || cfg.AuditDir != "/var/lib/tsunaro-console" || cfg.AuditAnchor != "tsunaro-console-audit" || cfg.Namespace != "tsunaro-system" || !cfg.FourEyes {
		t.Fatalf("config %+v: %v", cfg, err)
	}
	for v, ok := range map[string]bool{"30": true, "0": true, "3650": true, "-1": false, "3651": false, "30d": false} {
		env["CONSOLE_RETENTION_DAYS"] = v
		if err := configFromEnv(func(k string) string { return env[k] }).Validate(); (err == nil) != ok {
			t.Errorf("retention %q: %v", v, err)
		}
	}
	env["CONSOLE_RETENTION_DAYS"] = "30"
	// Without the variables the limits are the chart's defaults, for a person and for everybody.
	if cfg := configFromEnv(func(k string) string { return env[k] }); cfg.RequestLimitOpen != 15 || cfg.RequestLimitRate != 3 ||
		cfg.RequestLimitOpenTotal != 150 || cfg.RequestLimitRateTotal != 30 {
		t.Errorf("request limits without a setting: %d open, %d in 15 minutes, %d and %d over everybody",
			cfg.RequestLimitOpen, cfg.RequestLimitRate, cfg.RequestLimitOpenTotal, cfg.RequestLimitRateTotal)
	}
	limits := map[string]func(console.Config) int{
		"CONSOLE_REQUEST_LIMIT_OPEN":          func(c console.Config) int { return c.RequestLimitOpen },
		"CONSOLE_REQUEST_LIMIT_PER_15M":       func(c console.Config) int { return c.RequestLimitRate },
		"CONSOLE_REQUEST_LIMIT_OPEN_TOTAL":    func(c console.Config) int { return c.RequestLimitOpenTotal },
		"CONSOLE_REQUEST_LIMIT_PER_15M_TOTAL": func(c console.Config) int { return c.RequestLimitRateTotal },
	}
	for name, read := range limits {
		top := "1000"
		if strings.HasSuffix(name, "_TOTAL") {
			top = "100000"
		}
		for v, ok := range map[string]bool{"0": true, "7": true, top: true, "-1": false, top + "1": false, "many": false, "1.5": false} {
			env[name] = v
			cfg := configFromEnv(func(k string) string { return env[k] })
			if err := cfg.Validate(); (err == nil) != ok {
				t.Errorf("%s=%q: %v", name, v, err)
			}
			if got := read(cfg); v == "7" && got != 7 {
				t.Errorf("%s=7 read as %d", name, got)
			}
		}
		env[name] = ""
	}
	env["CONSOLE_AUDIT_DIR"] = ""
	env["CONSOLE_FOUR_EYES"], env["CONSOLE_RETENTION_DAYS"] = "", "30"
	if err := configFromEnv(func(k string) string { return env[k] }).Validate(); err == nil {
		t.Fatal("retention accepted without access management")
	}
}
