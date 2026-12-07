package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	proof "tsunaro.io/tailnet-operator/test/internal/gatewayprobe"
)

func holdDeps(t *testing.T, address string, dials *int, routed bool) probeDeps {
	t.Helper()
	route := "10.244.0.8/32"
	if !routed {
		route = "10.244.0.9/32"
	}
	return probeDeps{
		overlay: func(ctx context.Context, _, _ string) (net.Conn, error) {
			*dials++
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		},
		prefs:  func(context.Context) (*ipn.Prefs, error) { return &ipn.Prefs{RouteAll: true}, nil },
		status: func(context.Context) (*ipnstate.Status, error) { return selectedStatus(route), nil },
	}
}

func TestHeldConnectionExchangesOnOneConnection(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveHeld(ctx, l) }()
	defer func() { cancel(); <-done }()
	h := &holds{conns: map[int]net.Conn{}}
	defer h.close()
	dials := 0
	d := holdDeps(t, l.Addr().String(), &dials, true)
	if r := h.do(ctx, testConfig, "exchange", proof.HoldKeptPort, d); r.OK || r.Ended != proof.HoldNotHeld {
		t.Fatal("exchange without a held connection", r)
	}
	if r := h.do(ctx, testConfig, "open", proof.HoldRevokedPort, d); !r.OK || r.Port != proof.HoldRevokedPort {
		t.Fatal("open", r)
	}
	for range 3 {
		if r := h.do(ctx, testConfig, "exchange", proof.HoldRevokedPort, d); !r.OK {
			t.Fatal("exchange", r)
		}
	}
	if dials != 1 {
		t.Fatal("held connection was not reused", dials)
	}
	if r := h.do(ctx, testConfig, "fresh", proof.HoldRevokedPort, d); !r.OK || dials != 2 {
		t.Fatal("fresh exchange", r)
	}
	if r := h.do(ctx, testConfig, "exchange", proof.HoldRevokedPort, d); !r.OK || dials != 2 {
		t.Fatal("fresh exchange touched the held connection", r)
	}
	if r := h.do(ctx, testConfig, "open", proof.HoldKeptPort, holdDeps(t, l.Addr().String(), &dials, false)); r.OK || r.Ended != proof.ErrorNoRoute || dials != 2 {
		t.Fatal("dialled without a selected route", r)
	}
}

// Each server ends the connection in one way after the first exchange; the next exchange must say how.
func TestHeldConnectionEnds(t *testing.T) {
	for want, end := range map[string]func(*net.TCPConn){
		proof.HoldReset:   func(c *net.TCPConn) { _ = c.SetLinger(0); _ = c.Close() },
		proof.HoldClosed:  func(c *net.TCPConn) { _ = c.Close() },
		proof.HoldTimeout: func(*net.TCPConn) {},
	} {
		t.Run(want, func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ended := make(chan struct{})
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				frame := make([]byte, holdFrame)
				if _, err := c.Read(frame); err == nil {
					_ = writeFull(c, append([]byte(holdReplyMarker), frame[len(holdRequestMarker):]...))
				}
				end(c.(*net.TCPConn))
				<-ended
			}()
			defer close(ended)
			h := &holds{conns: map[int]net.Conn{}}
			defer h.close()
			dials := 0
			if r := h.do(context.Background(), testConfig, "open", proof.HoldRevokedPort, holdDeps(t, l.Addr().String(), &dials, true)); !r.OK {
				t.Fatal("open", r)
			}
			time.Sleep(50 * time.Millisecond)
			if got := h.exchange(proof.HoldRevokedPort, time.Now().Add(200*time.Millisecond)); got != want {
				t.Fatalf("ended %q, want %q", got, want)
			}
			if h.conns[proof.HoldRevokedPort] != nil {
				t.Fatal("ended connection kept")
			}
		})
	}
}

func TestHoldHandlerAcceptsOnlyExactBodies(t *testing.T) {
	calls := 0
	h := holdHandler(http.NotFoundHandler(), func(_ context.Context, action string, port int) proof.HoldResult {
		calls++
		return proof.HoldResult{Port: port, OK: true}
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/hold", strings.NewReader(proof.HoldRequestBody("open", proof.HoldKeptPort))))
	if r, err := proof.DecodeHoldResult(w.Body.Bytes()); err != nil || w.Code != 200 || r.Port != proof.HoldKeptPort {
		t.Fatal("valid hold request rejected", w.Code, err)
	}
	for _, body := range []string{"", `{"action":"open","port":8081}`, `{"action":"close","port":8082}`, proof.HoldRequestBody("open", proof.HoldKeptPort) + " "} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/hold", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("accepted %q", body)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/hold", nil))
	if w.Code != http.StatusBadRequest || calls != 1 {
		t.Fatal("GET reached the hold")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/probe", nil))
	if w.Code != http.StatusNotFound {
		t.Fatal("other routes do not reach the control handler")
	}
}
