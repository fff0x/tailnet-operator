//go:build linux

package enforce

import (
	"encoding/binary"
	"errors"
	"fmt"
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
	// The chain "mark" and its set exist only with reply sources: without them the table is the
	// one that Apply wrote before it knew reply sources.
	marks := func(want bool) {
		t.Helper()
		c, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
		if err != nil {
			t.Fatal(err)
		}
		got := false
		for _, chain := range chains {
			got = got || (chain.Table.Name == TableName && chain.Name == "mark")
		}
		_, err = c.GetSetByName(&nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}, "replies")
		if got != want || (err == nil) != want {
			t.Fatalf("chain mark: %t, set replies: %v, want both %t", got, err, want)
		}
	}
	marks(false)
	if err := Apply(Plan{Rules: full.Rules, Replies: []netipx.IPRange{r("100.78.16.0-100.78.31.255"), r("100.84.0.0-100.87.255.255")}}); err != nil {
		t.Fatal(err)
	}
	rules(map[string]int{"forward": 2, "original": 7, "reply": 7, "mark": 1})
	marks(true)
	if err := Apply(Plan{}); err != nil {
		t.Fatal(err)
	}
	rules(map[string]int{"forward": 2, "original": 2, "reply": 2})
	marks(false)

	// Hundreds of destinations: one set and one rule per chain each. Spaced addresses keep every
	// destination a range of its own; the old layout stopped answering at about 48.
	spaced := func(n int, f func(int) string) []Dst {
		var out []Dst
		for i := 0; i < n; i++ {
			out = append(out, Dst{netip.MustParsePrefix(f(i)), 5432, 5432})
		}
		return out
	}
	big := Plan{Rules: []Rule{
		{Srcs: []netipx.IPRange{r("100.64.0.1-100.64.0.1")}, Dsts: spaced(512, func(i int) string { return fmt.Sprintf("10.1.%d.%d/32", i>>7, 2*(i&127)) })},
		{V6: true, Srcs: []netipx.IPRange{r("fd7a:115c:a1e0::1-fd7a:115c:a1e0::1")}, Dsts: spaced(64, func(i int) string { return fmt.Sprintf("2001:db8::%x/128", 2*i+1) })},
	}}
	for i := 0; i < 8; i++ {
		big.Rules = append(big.Rules, Rule{Srcs: []netipx.IPRange{r(fmt.Sprintf("100.64.1.%d-100.64.1.%d", i, i))},
			Dsts: []Dst{{netip.MustParsePrefix(fmt.Sprintf("192.0.2.%d/32", i)), 443, 443}}})
	}
	if err := Apply(big); err != nil {
		t.Fatal(err)
	}
	rules(map[string]int{"forward": 2, "original": 12, "reply": 12})
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	for name, want := range map[string]int{"dst0_0": 1024, "dst1_0": 128, "src0": 2, "dst9_0": 2} {
		set, err := c.GetSetByName(table, name)
		if err != nil {
			t.Fatalf("set %s: %v", name, err)
		}
		elements, err := c.GetSetElements(set)
		if err != nil || len(elements) != want {
			t.Fatalf("set %s: %d elements (%v), want %d", name, len(elements), err, want)
		}
	}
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
//
// The last part puts a host with an address in 100.64.0.0/10 behind the router, and a copy of the
// rules of tailscaled into the forward path. The replies of that host pass only with the reply
// sources of the plan, and nothing else passes with them.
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

	// The target is the last of 339 destinations of one rule. Dropping it alone ends the
	// connection; the other 338 destinations do not let it through.
	many := func(withTarget bool) Plan {
		r := Rule{Srcs: []netipx.IPRange{netipx.RangeOfPrefix(netip.MustParsePrefix(peer + "/32"))}}
		for i := 0; i < 338; i++ {
			r.Dsts = append(r.Dsts, Dst{netip.MustParsePrefix(fmt.Sprintf("10.9.%d.%d/32", i>>7, 2*(i&127))), 8082, 8082})
		}
		if withTarget {
			r.Dsts = append(r.Dsts, Dst{netip.MustParsePrefix(target + "/32"), 8082, 8082})
		}
		return Plan{Rules: []Rule{r}}
	}
	wide := listen(server, target+":8082")
	if err := Apply(many(true)); err != nil {
		t.Fatal(err)
	}
	widePeer, wideTarget := connect(client, wide)
	carries("339 destinations", widePeer, wideTarget)
	if err := Apply(many(false)); err != nil {
		t.Fatal(err)
	}
	reset("target dropped from 339 destinations", widePeer, true)
	silent("target dropped from 339 destinations, at the target", wideTarget)
	if conn, err := dial(client, wide.Addr().String()); !errors.Is(err, syscall.ECONNREFUSED) {
		if err == nil {
			conn.Close()
		}
		t.Fatalf("new connection after the target was dropped: %v, want refused", err)
	}

	// A site host in 100.64.0.0/10, and the chain ts-forward of tailscaled 1.104.4 in nftables
	// mode as read from a gateway Pod: mark what enters through the tunnel, accept the mark, drop
	// every other packet from 100.64.0.0/10 into the tunnel, accept the rest. tailscaled jumps
	// to the chain from FORWARD in table ip filter; the copy hooks it into the forward path.
	const siteHost = "100.84.0.2"
	site := newNamespace(t)
	link(site, "lan1", "100.84.0.1", siteHost)
	ip(site, "route", "add", "100.64.0.0/24", "via", "100.84.0.1")
	device := func(name string) []byte { return append([]byte(name), make([]byte, unix.IFNAMSIZ-len(name))...) }
	mark := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
	c.AddRule(&nftables.Rule{Table: nat, Chain: &nftables.Chain{Name: "postrouting", Table: nat}, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: device("lan1")},
		&expr.Masq{}}})
	tailscaled := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "filter"})
	accept := nftables.ChainPolicyAccept
	tsForward := c.AddChain(&nftables.Chain{Name: "ts-forward", Table: tailscaled, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	for _, exprs := range [][]expr.Any{
		{&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: device(tunnel)},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mark(^uint32(0xff0000)), Xor: mark(0x40000)},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true}},
		{&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mark(0xff0000), Xor: mark(0)},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: mark(0x40000)},
			&expr.Verdict{Kind: expr.VerdictAccept}},
		{&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: device(tunnel)},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte{0xff, 0xc0, 0, 0}, Xor: []byte{0, 0, 0, 0}},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{100, 64, 0, 0}},
			&expr.Verdict{Kind: expr.VerdictDrop}},
		{&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: device(tunnel)},
			&expr.Verdict{Kind: expr.VerdictAccept}},
	} {
		c.AddRule(&nftables.Rule{Table: tailscaled, Chain: tsForward, Exprs: exprs})
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}

	// lost fails unless a new connection from n gets no answer.
	lost := func(name string, n *namespace, address string) {
		t.Helper()
		var conn net.Conn
		var err error
		n.do(func() { conn, err = net.DialTimeout("tcp", address, time.Second) })
		if err == nil {
			conn.Close()
		}
		if timeout := net.Error(nil); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("%s: %v, want no answer", name, err)
		}
	}
	// datagram sends one UDP datagram from the peer to the site host and waits for its echo.
	echo, err := func() (c net.PacketConn, err error) {
		site.do(func() { c, err = net.ListenPacket("udp", siteHost+":8083") })
		return
	}()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 1)
		for {
			_, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(b, from)
		}
	}()
	datagram := func(wait time.Duration) error {
		var conn net.Conn
		var err error
		client.do(func() { conn, err = net.Dial("udp", siteHost+":8083") })
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(wait))
		if _, err := conn.Write([]byte{1}); err != nil {
			return err
		}
		_, err = conn.Read(make([]byte, 1))
		return err
	}
	// The peer may reach the site host on port 8083; the replies of the routes pass.
	allowSite := func(rules bool, routes ...string) Plan {
		var p Plan
		if rules {
			p.Rules = []Rule{{Srcs: []netipx.IPRange{netipx.RangeOfPrefix(netip.MustParsePrefix(peer + "/32"))},
				Dsts: []Dst{{netip.MustParsePrefix("100.84.0.0/24"), 8083, 8083}}}}
		}
		for _, route := range routes {
			p.Replies = append(p.Replies, ReplySources([]netip.Prefix{netip.MustParsePrefix(route)})...)
		}
		return p
	}
	atSiteHost := listen(site, siteHost+":8083")

	// Without reply sources tailscaled drops every reply of the site host.
	if err := Apply(allowSite(true)); err != nil {
		t.Fatal(err)
	}
	lost("site host without reply sources", client, atSiteHost.Addr().String())
	if err := datagram(300 * time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("datagram without reply sources: %v, want no answer", err)
	}
	// A route that does not hold the site host changes nothing.
	if err := Apply(allowSite(true, "100.78.16.0/20")); err != nil {
		t.Fatal(err)
	}
	lost("site host outside the reply sources", client, atSiteHost.Addr().String())
	// With its route, the replies pass, for TCP and for another protocol.
	if err := Apply(allowSite(true, "100.84.0.0/14")); err != nil {
		t.Fatal(err)
	}
	sitePeer, atSite := connect(client, atSiteHost)
	idleSitePeer, fromSite := connect(client, atSiteHost)
	carries("site host, first", sitePeer, atSite)
	carries("site host, second", idleSitePeer, fromSite)
	if err := datagram(5 * time.Second); err != nil {
		t.Fatalf("datagram with reply sources: %v", err)
	}
	// Only replies pass: a connection that the site host starts still gets no answer.
	lost("new connection from the site host", site, listen(client, peer+":9001").Addr().String())
	// The mark does not bypass the mirror: without the rule the connections end with a reset.
	if err := Apply(allowSite(false, "100.84.0.0/14")); err != nil {
		t.Fatal(err)
	}
	reset("site host, packet from the peer", sitePeer, true)
	silent("site host, packet from the peer, at the site host", atSite)
	reset("site host, packet from the site host", fromSite, true)
	silent("site host, packet from the site host, at the peer", idleSitePeer)
}
