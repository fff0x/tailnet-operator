//go:build linux

package enforce

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	// TableName is the nftables table (family inet) that holds the mirror.
	TableName = "tsunaro_enforce"
	// tunnel is the interface of kernel-mode tailscaled.
	tunnel = "tailscale0"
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
// ponytail: one rule per destination, evaluated in order, so the cost per packet is linear in the
// number of destinations of the node's filter. The upgrade path is a verdict map keyed by
// destination and port per source set.
func Apply(p Plan) error {
	c, err := nftables.New()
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

	for i, r := range p.Rules {
		family, size, key := byte(unix.NFPROTO_IPV4), uint32(4), nftables.TypeIPAddr
		srcOffset, dstOffset := uint32(12), uint32(16)
		if r.V6 {
			family, size, key = unix.NFPROTO_IPV6, 16, nftables.TypeIP6Addr
			srcOffset, dstOffset = 8, 24
		}
		var sources *nftables.Set
		if !r.Any {
			sources = &nftables.Set{Table: t, Name: fmt.Sprintf("src%d", i), KeyType: key, Interval: true}
			var elements []nftables.SetElement
			for _, s := range r.Srcs {
				elements = append(elements, nftables.SetElement{Key: s.From().AsSlice()})
				// The interval ends before the next address; the last address of the family has none.
				if end := s.To().Next(); end.IsValid() {
					elements = append(elements, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
				}
			}
			if err := c.AddSet(sources, elements); err != nil {
				return err
			}
		}
		// peer is the tailnet side of the packet, target the side behind the gateway.
		rule := func(chain *nftables.Chain, peerOffset, targetOffset, portOffset uint32, d Dst) {
			exprs := []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
			}
			if sources != nil {
				exprs = append(exprs,
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: peerOffset, Len: size},
					&expr.Lookup{SourceRegister: 1, SetName: sources.Name, SetID: sources.ID})
			}
			if d.Net.Bits() > 0 {
				exprs = append(exprs, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: targetOffset, Len: size})
				if d.Net.Bits() < int(size)*8 {
					exprs = append(exprs, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: size, Mask: mask(d.Net), Xor: make([]byte, size)})
				}
				exprs = append(exprs, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: d.Net.Addr().AsSlice()})
			}
			if d.First != 0 || d.Last != 0xffff {
				exprs = append(exprs,
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: portOffset, Len: 2},
					&expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: binary.BigEndian.AppendUint16(nil, d.First), ToData: binary.BigEndian.AppendUint16(nil, d.Last)})
			}
			c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})})
		}
		for _, d := range r.Dsts {
			rule(original, srcOffset, dstOffset, 2, d) // saddr in sources, daddr and dport the target
			rule(reply, dstOffset, srcOffset, 0, d)    // daddr in sources, saddr and sport the target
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

func mask(p netip.Prefix) []byte {
	m := make([]byte, p.Addr().BitLen()/8)
	for i := 0; i < p.Bits(); i++ {
		m[i/8] |= 0x80 >> (i % 8)
	}
	return m
}
