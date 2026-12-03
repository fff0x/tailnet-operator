//go:build linux

package enforce

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

// The tests in this file change the packet filter of the kernel. They need CAP_NET_ADMIN in a
// network namespace of their own, and TestForwardedConnections needs the ip command:
//
//	ENFORCE_NFT_TEST=1 unshare -Urn go test ./internal/enforce -run 'TestApply|TestForwardedConnections' -count=1
func privateNamespace(t *testing.T) {
	t.Helper()
	if os.Getenv("ENFORCE_NFT_TEST") == "" {
		t.Skip("needs CAP_NET_ADMIN in a private network namespace; see the comment on privateNamespace")
	}
}

// The kernel must accept the batch, and a second Apply must replace the first.
func TestApply(t *testing.T) {
	privateNamespace(t)
	rules := func(want map[string]int) {
		t.Helper()
		c, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
		if err != nil {
			t.Fatal(err)
		}
		var table *nftables.Table
		for _, candidate := range tables {
			if candidate.Name == TableName {
				if table != nil {
					t.Fatal("table exists twice")
				}
				table = candidate
			}
		}
		if table == nil {
			t.Fatal("table missing")
		}
		for chain, n := range want {
			got, err := c.GetRules(table, &nftables.Chain{Name: chain, Table: table})
			if err != nil || len(got) != n {
				t.Fatalf("chain %s: %d rules (%v), want %d", chain, len(got), err, n)
			}
		}
	}
	r := func(s string) netipx.IPRange { v, _ := netipx.ParseIPRange(s); return v }
	full := Plan{Rules: []Rule{
		{Srcs: []netipx.IPRange{r("100.64.0.1-100.64.0.4"), r("100.64.0.9-100.64.0.9"), r("255.255.255.0-255.255.255.255")},
			Dsts: []Dst{{netip.MustParsePrefix("192.0.2.0/24"), 443, 443}, {netip.MustParsePrefix("192.0.2.7/32"), 8000, 8999}, {netip.MustParsePrefix("10.0.0.0/7"), 0, 65535}}},
		{Any: true, Dsts: []Dst{{netip.MustParsePrefix("0.0.0.0/0"), 22, 22}}},
		{V6: true, Srcs: []netipx.IPRange{r("fd7a:115c:a1e0::1-fd7a:115c:a1e0::ffff")}, Dsts: []Dst{{netip.MustParsePrefix("2001:db8::/61"), 1, 1024}}},
	}}
	if err := Apply(full); err != nil {
		t.Fatal(err)
	}
	rules(map[string]int{"forward": 2, "original": 7, "reply": 7})
	if err := Apply(Plan{}); err != nil {
		t.Fatal(err)
	}
	rules(map[string]int{"forward": 2, "original": 2, "reply": 2})
}

// namespace is a goroutine on a thread with a network namespace of its own.
type namespace struct {
	tid int
	run chan func()
}

func newNamespace(t *testing.T) *namespace {
	t.Helper()
	n := &namespace{run: make(chan func())}
	tid, failed := make(chan int), make(chan error)
	go func() {
		// Never unlocked: the thread, and with it the namespace, ends with the goroutine.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			failed <- err
			return
		}
		tid <- unix.Gettid()
		for f := range n.run {
			f()
		}
	}()
	select {
	case err := <-failed:
		t.Fatal(err)
	case n.tid = <-tid:
	}
	t.Cleanup(func() { close(n.run) })
	return n
}

// do runs f on the thread of the namespace. A socket or a child process that f creates lives in
// the namespace; the socket stays there when another goroutine uses it later.
func (n *namespace) do(f func()) {
	done := make(chan struct{})
	n.run <- func() { f(); close(done) }
	<-done
}

// A router between a tailnet side (interface tailscale0) and a LAN side forwards with source NAT,
// as the gateway does. An open connection must end with a reset on the next packet from either
// side once the plan stops allowing it, and the packet must not reach the other side. A connection
// that the plan still allows, and a connection that did not come from the tailnet, must go on.
func TestForwardedConnections(t *testing.T) {
	privateNamespace(t)
	const (
		peer   = "100.64.0.1"
		target = "192.0.2.2"
	)
	client, server := newNamespace(t), newNamespace(t)
	ip := func(n *namespace, args ...string) {
		t.Helper()
		var out []byte
		var err error
		run := func() { out, err = exec.Command("ip", args...).CombinedOutput() }
		if n == nil {
			run() // the namespace of the test itself is the router
		} else {
			n.do(run)
		}
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	link := func(n *namespace, device, router, address string) {
		t.Helper()
		ip(nil, "link", "add", device, "type", "veth", "peer", "name", "eth0", "netns", strconv.Itoa(n.tid))
		ip(nil, "addr", "add", router+"/24", "dev", device)
		ip(nil, "link", "set", device, "up")
		ip(n, "addr", "add", address+"/24", "dev", "eth0")
		ip(n, "link", "set", "eth0", "up")
	}
	link(client, tunnel, "100.64.0.254", peer)
	link(server, "lan0", "192.0.2.1", target)
	ip(client, "route", "add", "default", "via", "100.64.0.254")
	ip(server, "route", "add", "100.64.0.0/24", "via", "192.0.2.1")
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0); err != nil {
		t.Fatal(err)
	}
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	nat := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "nat"})
	lan := make([]byte, unix.IFNAMSIZ)
	copy(lan, "lan0")
	c.AddRule(&nftables.Rule{Table: nat,
		Chain: c.AddChain(&nftables.Chain{Name: "postrouting", Table: nat, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource}),
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: lan},
			&expr.Masq{}}})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}

	listen := func(n *namespace, address string) net.Listener {
		t.Helper()
		var l net.Listener
		var err error
		n.do(func() { l, err = net.Listen("tcp", address) })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	dial := func(n *namespace, address string) (net.Conn, error) {
		var conn net.Conn
		var err error
		n.do(func() { conn, err = net.DialTimeout("tcp", address, 5*time.Second) })
		return conn, err
	}
	// connect returns the two ends of a new connection from n to the listener.
	connect := func(n *namespace, l net.Listener) (net.Conn, net.Conn) {
		t.Helper()
		near, err := dial(n, l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		far, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { near.Close(); far.Close() })
		return near, far
	}
	deadline := func(conns ...net.Conn) {
		for _, conn := range conns {
			conn.SetDeadline(time.Now().Add(5 * time.Second))
		}
	}
	carries := func(name string, a, b net.Conn) {
		t.Helper()
		for _, way := range [][2]net.Conn{{a, b}, {b, a}} {
			deadline(a, b)
			if _, err := way[0].Write([]byte{1}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if _, err := io.ReadFull(way[1], make([]byte, 1)); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
	reset := func(name string, conn net.Conn, send bool) {
		t.Helper()
		deadline(conn)
		if send {
			conn.Write([]byte{1}) // the reset answers this packet; the write itself succeeds
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("%s: %v, want a reset", name, err)
		}
	}
	// silent fails when the other end of a connection delivered what the reset end sent.
	silent := func(name string, conn net.Conn) {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: read %d bytes (%v), want nothing", name, n, err)
		}
	}
	allow := func(ports ...uint16) Plan {
		r := Rule{Srcs: []netipx.IPRange{netipx.RangeOfPrefix(netip.MustParsePrefix(peer + "/32"))}}
		for _, port := range ports {
			r.Dsts = append(r.Dsts, Dst{netip.MustParsePrefix("192.0.2.0/24"), port, port})
		}
		return Plan{Rules: []Rule{r}}
	}

	revoked, kept := listen(server, target+":8080"), listen(server, target+":8081")
	if err := Apply(allow(8080, 8081)); err != nil {
		t.Fatal(err)
	}
	fromPeer, atTarget := connect(client, revoked)
	idlePeer, fromTarget := connect(client, revoked)
	aborted, abortedTarget := connect(client, revoked)
	keptPeer, keptTarget := connect(client, kept)
	fromLAN, atPeer := connect(server, listen(client, peer+":9000"))
	carries("before the change, first", fromPeer, atTarget)
	carries("before the change, second", idlePeer, fromTarget)
	carries("before the change, third", aborted, abortedTarget)
	carries("before the change, allowed port", keptPeer, keptTarget)
	carries("before the change, from the LAN", fromLAN, atPeer)

	if err := Apply(allow(8081)); err != nil {
		t.Fatal(err)
	}
	reset("packet from the peer", fromPeer, true)
	silent("packet from the peer, at the target", atTarget)
	reset("packet from the target", fromTarget, true)
	silent("packet from the target, at the peer", idlePeer)
	// An RST passes: the peer aborts, and the target must see it.
	aborted.(*net.TCPConn).SetLinger(0)
	aborted.Close()
	reset("abort by the peer", abortedTarget, false)
	if conn, err := dial(client, revoked.Addr().String()); !errors.Is(err, syscall.ECONNREFUSED) {
		if err == nil {
			conn.Close()
		}
		t.Fatalf("new connection to the revoked port: %v, want refused", err)
	}
	carries("after the change, allowed port", keptPeer, keptTarget)
	carries("after the change, from the LAN", fromLAN, atPeer)

	if err := Apply(Plan{}); err != nil {
		t.Fatal(err)
	}
	reset("nothing allowed", keptPeer, true)
	carries("nothing allowed, from the LAN", fromLAN, atPeer)
}
