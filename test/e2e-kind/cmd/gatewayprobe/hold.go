package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	proof "tsunaro.io/tailnet-operator/test/internal/gatewayprobe"
)

const holdRequestMarker = "GWHOLD01"
const holdReplyMarker = "GWHREP01"
const holdFrame = len(holdRequestMarker) + challengeSize

// holdLifetime bounds a held connection on both sides, as probeTimeout bounds one exchange.
var holdLifetime = 12 * time.Minute

// serveHeld answers fixed-size frames on one connection until it ends or holdLifetime passes.
func serveHeld(ctx context.Context, listener net.Listener) error {
	return serveConns(ctx, listener, func(c net.Conn) {
		defer c.Close()
		if c.SetDeadline(time.Now().Add(holdLifetime)) != nil {
			return
		}
		frame := make([]byte, holdFrame)
		for {
			if _, err := io.ReadFull(c, frame); err != nil || string(frame[:len(holdRequestMarker)]) != holdRequestMarker {
				return
			}
			if writeFull(c, append([]byte(holdReplyMarker), frame[len(holdRequestMarker):]...)) != nil {
				return
			}
		}
	})
}

// holds keeps at most one connection per hold port open across control requests, so the test can
// watch what a policy change does to a connection that is already established.
type holds struct {
	mu    sync.Mutex
	conns map[int]net.Conn
}

// do opens the held connection to port, exchanges on it, or ("fresh") dials a new connection
// for one exchange and closes it again, without touching the held one.
func (h *holds) do(ctx context.Context, config proof.Config, action string, port int, d probeDeps) (r proof.HoldResult) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r.Port = port
	defer func() { r.OK = r.Ended == "" }()
	if action == "exchange" {
		r.Ended = h.exchange(port, time.Now().Add(probeTimeout))
		return r
	}
	if action == "open" {
		h.drop(port)
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	c, ended := dialHold(ctx, config, port, d)
	if ended != "" {
		r.Ended = ended
		return r
	}
	deadline, _ := ctx.Deadline()
	if action == "fresh" {
		r.Ended = exchangeOn(c, deadline)
		_ = c.Close()
		return r
	}
	h.conns[port] = c
	r.Ended = h.exchange(port, deadline)
	return r
}

// dialHold dials port on the target through the gateway, after the same route check as probe.
func dialHold(ctx context.Context, config proof.Config, port int, d probeDeps) (net.Conn, string) {
	prefs, err := d.prefs(ctx)
	if err != nil {
		return nil, proof.ErrorState
	}
	status, err := d.status(ctx)
	if err != nil || ctx.Err() != nil {
		return nil, proof.ErrorState
	}
	if !routeSelected(status, prefs, netip.MustParseAddr(config.GatewayIPv4), netip.MustParseAddr(config.TargetIPv4)) {
		return nil, proof.ErrorNoRoute
	}
	c, err := d.overlay(ctx, "tcp", net.JoinHostPort(config.TargetIPv4, strconv.Itoa(port)))
	if err != nil || c == nil {
		if c != nil {
			_ = c.Close()
		}
		return nil, proof.ErrorDial
	}
	return c, ""
}

// exchange runs one fresh challenge on the held connection. Any failure closes it: after a
// partial frame the stream cannot be trusted again, and the test reads the first failure as the end.
func (h *holds) exchange(port int, deadline time.Time) string {
	c := h.conns[port]
	if c == nil {
		return proof.HoldNotHeld
	}
	ended := exchangeOn(c, deadline)
	if ended != "" {
		h.drop(port)
	}
	return ended
}

func exchangeOn(c net.Conn, deadline time.Time) string {
	challenge, err := newChallenge()
	if err != nil {
		return proof.ErrorRandom
	}
	reply := make([]byte, holdFrame)
	err = c.SetDeadline(deadline)
	if err == nil {
		err = writeFull(c, append([]byte(holdRequestMarker), challenge...))
	}
	if err == nil {
		_, err = io.ReadFull(c, reply)
	}
	if err == nil && bytes.Equal(reply, append([]byte(holdReplyMarker), challenge...)) && c.SetDeadline(time.Time{}) == nil {
		return ""
	}
	return holdEnd(err)
}

// holdEnd classifies why a held connection ended. tsnet's gonet reports a TCP reset only in the
// text of the error ("connection reset by peer"), the kernel stack as ECONNRESET with the same text.
func holdEnd(err error) string {
	var networkError net.Error
	switch {
	case err == nil:
		return proof.HoldFailed // The reply was wrong.
	case errors.As(err, &networkError) && networkError.Timeout():
		return proof.HoldTimeout
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return proof.HoldClosed
	case strings.Contains(err.Error(), "connection reset by peer"):
		return proof.HoldReset
	default:
		return proof.HoldFailed
	}
}

func (h *holds) drop(port int) {
	if c := h.conns[port]; c != nil {
		_ = c.Close()
		delete(h.conns, port)
	}
}

func (h *holds) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for port := range h.conns {
		h.drop(port)
	}
}

// holdHandler serves POST /hold in front of the control handler, with the exact request bodies of
// proof.HoldRequestBody only.
func holdHandler(next http.Handler, do func(context.Context, string, int) proof.HoldResult) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/hold" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		b, err := io.ReadAll(io.LimitReader(r.Body, 129))
		if r.Method != http.MethodPost || err != nil {
			http.Error(w, "rejected", http.StatusBadRequest)
			return
		}
		for _, action := range []string{"open", "exchange", "fresh"} {
			for _, port := range []int{proof.HoldRevokedPort, proof.HoldKeptPort} {
				if string(b) == proof.HoldRequestBody(action, port) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(do(r.Context(), action, port))
					return
				}
			}
		}
		http.Error(w, "rejected", http.StatusBadRequest)
	})
}
