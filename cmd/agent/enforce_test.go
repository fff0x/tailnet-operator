package main

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"

	"tailscale.com/client/local"
)

// localAPI serves debug as the debug endpoint of a tailscaled socket. Its
// debug-packet-filter-rules always answers with the stale rule for 10.0.0.1, as tailscaled does
// after a filter change.
func localAPI(t *testing.T, debug http.HandlerFunc) *local.Client {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "ts.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/localapi/v0/debug", debug)
	mux.HandleFunc("/localapi/v0/debug-packet-filter-rules", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`[{"SrcIPs":["10.0.0.1"]}]`))
	})
	server := &http.Server{Handler: mux}
	go server.Serve(ln)
	t.Cleanup(func() { server.Close() })
	return &local.Client{Socket: socket, UseSocketOnly: true}
}

// The enforcer must follow the filter that tailscaled applies, not the one of its cached netmap:
// with the cached one a new grant is reset for ever and a revoked one stays open.
func TestFilterRulesReadsLiveNetmap(t *testing.T) {
	lc := localAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Query().Get("action") != "current-netmap" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		w.Write([]byte(`{"Peers":[],"PacketFilterRules":[{"SrcIPs":["10.0.0.2"],"DstPorts":[{"IP":"10.1.0.0/24","Ports":{"First":443,"Last":443}}],"IPProto":[6]}]}`))
	})
	rules, err := filterRules(context.Background(), lc)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || len(rules[0].SrcIPs) != 1 || rules[0].SrcIPs[0] != "10.0.0.2" ||
		len(rules[0].DstPorts) != 1 || rules[0].DstPorts[0].IP != "10.1.0.0/24" || rules[0].DstPorts[0].Ports.Last != 443 ||
		len(rules[0].IPProto) != 1 || rules[0].IPProto[0] != 6 {
		t.Fatalf("got %+v, want the rule of current-netmap", rules)
	}
}

// A tailscaled that cannot name its live filter is a read error: the enforcer then installs
// nothing new and /healthz fails. An empty filter must not be inferred from a missing answer.
func TestFilterRulesWithoutLiveFilter(t *testing.T) {
	for name, debug := range map[string]http.HandlerFunc{
		"netmap without the key": func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"Peers":[]}`)) },
		"unknown action": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `unknown action "current-netmap"`, http.StatusBadRequest)
		},
	} {
		if rules, err := filterRules(context.Background(), localAPI(t, debug)); err == nil {
			t.Fatalf("%s: got %+v without an error", name, rules)
		}
	}
}
