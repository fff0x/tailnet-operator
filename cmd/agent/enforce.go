package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"reflect"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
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
		rules, err := lc.DebugPacketFilterRules(ctx)
		if err != nil {
			return err
		}
		// Like tailscaled, keep the rules that parse when one does not.
		matches, parseErr := filter.MatchesFromFilterRules(rules)
		plan := enforce.FromMatches(matches)
		if applied == nil || !reflect.DeepEqual(*applied, plan) {
			if err := enforce.Apply(plan); err != nil {
				return err
			}
			applied = &plan
			log.Printf("flow enforcement: mirrored %d of %d filter rules", len(plan.Rules), len(rules))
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
