//go:build linux

package enforce

import (
	"encoding/binary"
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"tailscale.com/tsconst"
)

const (
	// TableName is the nftables table (family inet) that holds the mirror.
	TableName = "tsunaro_enforce"
	// tunnel is the interface of kernel-mode tailscaled.
	tunnel = "tailscale0"
	// netlinkBuffer is the send and receive buffer of the netlink socket.
	netlinkBuffer = 32 << 20
)

// Apply replaces the table with the rules of p in one netlink batch: the kernel swaps the old
// rules for the new ones atomically, or keeps the old ones when it refuses the batch.
//
// The chain "forward" hooks into the forward path and looks at TCP only. A packet in the original
// direction of a connection that entered through the tunnel goes to chain "original", a packet in
// the reply direction that leaves through the tunnel to chain "reply". Each of the two accepts
// what p allows and RST segments, and answers everything else with a TCP reset. Connections that
// did not come from the tailnet, other protocols and the traffic of the Pod itself match neither
// jump. A packet that conntrack assigns to no connection matches neither jump, too; it cannot
// belong to a forwarded connection, because the gateway forwards with source NAT.
//
// Each filter rule becomes one set of sources and, per port range of its destinations, one set of
// target networks and one rule in each chain. The kernel looks addresses up in the sets, so the
// number of destinations hardly changes the cost per packet.
//
// With reply sources (Plan.Replies), a second base chain, "mark", runs before the rules of
// tailscaled. In its chain ts-forward, tailscaled accepts a packet that carries its mark for
// subnet routes, and drops every other packet into the tunnel whose source is in 100.64.0.0/10.
// It sets the mark on what enters through the tunnel, so the replies of a host in an advertised
// route in that range are dropped. "mark" sets the same mark on a packet that leaves through the
// tunnel in the reply direction of a connection, from a source in the reply sources, for every
// protocol. A new connection from such a source is in the original direction and stays dropped.
// The chain accepts nothing itself: "forward" sees the packet as before. Without reply sources
// the table has neither the chain nor its set.
//
// ponytail: the mark and its place before the drop are internals of tailscaled, which writes
// them in host byte order from 1.100.0 on. When tailscaled changes either, the replies are
// dropped again and nothing more is let through. The upgrade path is a setting of tailscaled
// for the forged-source rule; it has none.
//
// ponytail: the chains are evaluated in order, so the cost per packet grows with the number of
// filter rules and port ranges, and every set and rule is one message of about 1.5 KiB that the
// receive buffer of the netlink socket must hold. The upgrade path is to merge filter rules with
// the same destinations.
func Apply(p Plan) error {
	// Large buffers keep the kernel's answers to a big batch; with CAP_NET_ADMIN the size is
	// forced, otherwise net.core.rmem_max and wmem_max cap it. A refused size is not an error:
	// the batch may still fit.
	c, err := nftables.New(nftables.WithSockOptions(func(nc *netlink.Conn) error {
		_ = nc.SetReadBuffer(netlinkBuffer)
		_ = nc.SetWriteBuffer(netlinkBuffer)
		return nil
	}))
	if err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	// add, delete, add: the delete never fails on a missing table, and the batch is one transaction.
	c.AddTable(t)
	c.DelTable(t)
	c.AddTable(t)
	accept := nftables.ChainPolicyAccept
	forward := c.AddChain(&nftables.Chain{Name: "forward", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	original := c.AddChain(&nftables.Chain{Name: "original", Table: t})
	reply := c.AddChain(&nftables.Chain{Name: "reply", Table: t})

	tcp := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
	}
	jump := func(device expr.MetaKey, direction byte, chain *nftables.Chain) {
		name := make([]byte, unix.IFNAMSIZ)
		copy(name, tunnel)
		c.AddRule(&nftables.Rule{Table: t, Chain: forward, Exprs: append(append([]expr.Any{}, tcp...),
			&expr.Meta{Key: device, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name},
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{direction}},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: chain.Name})})
	}
	jump(expr.MetaKeyIIFNAME, 0, original) // IP_CT_DIR_ORIGINAL
	jump(expr.MetaKeyOIFNAME, 1, reply)    // IP_CT_DIR_REPLY

	if len(p.Replies) > 0 {
		sources, err := addSet(c, t, "replies", nftables.TypeIPAddr, p.Replies)
		if err != nil {
			return err
		}
		name := make([]byte, unix.IFNAMSIZ)
		copy(name, tunnel)
		native := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
		mark := c.AddChain(&nftables.Chain{Name: "mark", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityMangle, Policy: &accept})
		c.AddRule(&nftables.Rule{Table: t, Chain: mark, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name},
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}}, // IP_CT_DIR_REPLY
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
			&expr.Lookup{SourceRegister: 1, SetName: sources.Name, SetID: sources.ID},
			// meta mark set meta mark & ^mask ^ mark: only the bits of tailscaled change.
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native(^uint32(tsconst.LinuxFwmarkMaskNum)), Xor: native(tsconst.LinuxSubnetRouteMarkNum)},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true}}})
	}

	for i, r := range p.Rules {
		family, size, key := byte(unix.NFPROTO_IPV4), uint32(4), nftables.TypeIPAddr
		srcOffset, dstOffset := uint32(12), uint32(16)
		if r.V6 {
			family, size, key = unix.NFPROTO_IPV6, 16, nftables.TypeIP6Addr
			srcOffset, dstOffset = 8, 24
		}
		var sources *nftables.Set
		if !r.Any {
			if sources, err = addSet(c, t, fmt.Sprintf("src%d", i), key, r.Srcs); err != nil {
				return err
			}
		}
		for j, g := range r.targets() {
			var targets *nftables.Set
			if !g.All {
				if targets, err = addSet(c, t, fmt.Sprintf("dst%d_%d", i, j), key, g.Nets); err != nil {
					return err
				}
			}
			// peer is the tailnet side of the packet, target the side behind the gateway.
			rule := func(chain *nftables.Chain, peerOffset, targetOffset, portOffset uint32) {
				exprs := []expr.Any{
					&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
				}
				if g.First != 0 || g.Last != 0xffff {
					exprs = append(exprs,
						&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: portOffset, Len: 2},
						&expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: binary.BigEndian.AppendUint16(nil, g.First), ToData: binary.BigEndian.AppendUint16(nil, g.Last)})
				}
				for _, s := range []struct {
					set    *nftables.Set
					offset uint32
				}{{sources, peerOffset}, {targets, targetOffset}} {
					if s.set != nil {
						exprs = append(exprs,
							&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: s.offset, Len: size},
							&expr.Lookup{SourceRegister: 1, SetName: s.set.Name, SetID: s.set.ID})
					}
				}
				c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})})
			}
			rule(original, srcOffset, dstOffset, 2) // saddr in sources, daddr and dport the target
			rule(reply, dstOffset, srcOffset, 0)    // daddr in sources, saddr and sport the target
		}
	}
	for _, chain := range []*nftables.Chain{original, reply} {
		// An RST always passes, so that the other side of an ended connection closes as well.
		c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: []expr.Any{
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x04}, Xor: []byte{0}},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0}},
			&expr.Verdict{Kind: expr.VerdictAccept}}})
		c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_TCP_RST}}})
	}
	return c.Flush()
}

// setChunk bounds the elements of one netlink message; a message must fit the socket buffer.
const setChunk = 512

// addSet adds an interval set of the ranges to the batch, in messages of at most setChunk
// elements. Each range ends before the next address; the last address of the family has no end.
func addSet(c *nftables.Conn, t *nftables.Table, name string, key nftables.SetDatatype, ranges []netipx.IPRange) (*nftables.Set, error) {
	s := &nftables.Set{Table: t, Name: name, KeyType: key, Interval: true}
	var elements []nftables.SetElement
	for _, r := range ranges {
		elements = append(elements, nftables.SetElement{Key: r.From().AsSlice()})
		if end := r.To().Next(); end.IsValid() {
			elements = append(elements, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
		}
	}
	first := elements[:min(setChunk, len(elements))]
	if err := c.AddSet(s, first); err != nil {
		return nil, err
	}
	for rest := elements[len(first):]; len(rest) > 0; rest = rest[min(setChunk, len(rest)):] {
		if err := c.SetAddElements(s, rest[:min(setChunk, len(rest))]); err != nil {
			return nil, err
		}
	}
	return s, nil
}
