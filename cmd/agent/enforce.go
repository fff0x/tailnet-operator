package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"reflect"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
	"tailscale.com/wgengine/filter"

	"tsunaro.io/tailnet-operator/internal/enforce"
)

const (
	modeEnforce = "gateway-enforce"
	// enforceInterval bounds how long a policy change takes to reach the forward path when the
	// notification of tailscaled is missed.
	enforceInterval = 5 * time.Second
	// enforceStale is the age of the last successful comparison after which /healthz fails.
	enforceStale = 30 * time.Second
)

// runEnforce keeps the forward path of this network namespace in line with the packet filter of
// the tailscaled behind socket. It installs nothing before it has read a filter. When a read or
// a write fails, the last mirror stays in place: nothing that was revoked is allowed again, and
// /healthz on healthAddr fails once the last successful comparison is older than enforceStale.
func runEnforce(ctx context.Context, socket, healthAddr string) error {
	lc := &local.Client{Socket: socket, UseSocketOnly: true}
	var synced atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if time.Since(time.Unix(0, synced.Load())) > enforceStale {
			http.Error(w, "packet filter not mirrored", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	})
	server := &http.Server{Addr: healthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ListenAndServe() }()
	defer server.Close()

	changed := make(chan struct{}, 1)
	go watchFilter(ctx, lc, changed)

	var applied *enforce.Plan
	mirror := func() error {
		ctx, cancel := context.WithTimeout(ctx, enforceInterval)
		defer cancel()
		rules, err := filterRules(ctx, lc)
		if err != nil {
			return err
		}
		// Like tailscaled, keep the rules that parse when one does not.
		matches, parseErr := filter.MatchesFromFilterRules(rules)
		plan := enforce.FromMatches(matches)
		// The routes that this node advertises name the hosts whose replies need the mark.
		prefs, err := lc.GetPrefs(ctx)
		if err != nil {
			return err
		}
		plan.Replies = enforce.ReplySources(prefs.AdvertiseRoutes)
		if applied == nil || !reflect.DeepEqual(*applied, plan) {
			if err := enforce.Apply(plan); err != nil {
				return err
			}
			applied = &plan
			log.Printf("flow enforcement: mirrored %d of %d filter rules", len(plan.Rules), len(rules))
			if len(plan.Replies) > 0 {
				log.Printf("flow enforcement: replies pass from %d advertised ranges in 100.64.0.0/10", len(plan.Replies))
			}
		}
		synced.Store(time.Now().UnixNano())
		return parseErr
	}
	tick := time.NewTicker(enforceInterval)
	defer tick.Stop()
	var lastErr string
	for {
		if err := mirror(); err != nil && err.Error() != lastErr {
			lastErr = err.Error()
			log.Printf("flow enforcement: %v", err)
		} else if err == nil {
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-serveErr:
			return errors.Join(errors.New("flow enforcement: health listener stopped"), err)
		case <-tick.C:
		case <-changed:
		}
	}
}

// filterRules reads the packet filter that tailscaled applies now. From 1.102.4 on, tailscaled
// keeps a filter change out of its cached netmap, and debug-packet-filter-rules answers from that
// cache: it returns the filter of the last full netmap. Only the debug action current-netmap
// carries the live rules. An older tailscaled does not know the action; that is a read error.
// ponytail: each read decodes the whole netmap, peers included. For a gateway with very many
// peers, read the filter from the netmap of the IPN bus watch that watchFilter holds open.
func filterRules(ctx context.Context, lc *local.Client) ([]tailcfg.FilterRule, error) {
	raw, err := lc.DebugResultJSON(ctx, "current-netmap")
	if err != nil {
		return nil, err
	}
	nm, _ := raw.(map[string]any)
	v, ok := nm["PacketFilterRules"]
	if !ok {
		return nil, errors.New("current-netmap carries no PacketFilterRules")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var rules []tailcfg.FilterRule
	return rules, json.Unmarshal(b, &rules)
}

// watchFilter signals changed for every notification of tailscaled, so that a new netmap is
// mirrored at once and not only with the next tick. Each signal only causes a read.
func watchFilter(ctx context.Context, lc *local.Client, changed chan<- struct{}) {
	for ctx.Err() == nil {
		if w, err := lc.WatchIPNBus(ctx, 0); err == nil {
			for {
				if _, err := w.Next(); err != nil {
					break
				}
				select {
				case changed <- struct{}{}:
				default:
				}
			}
			w.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
