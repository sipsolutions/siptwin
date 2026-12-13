package gen

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// sutAddrs are the SUT's addresses. A zero port matches any port.
type sutAddrs []netip.AddrPort

func parseSUT(list []string) (sutAddrs, error) {
	if len(list) == 0 {
		return nil, fmt.Errorf("--sut is required: the SUT's ip:port, or its ip")
	}
	var sut sutAddrs
	for _, s := range list {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
			sut = append(sut, netip.AddrPortFrom(ip, 0))
			continue
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || !ap.Addr().Is4() {
			return nil, fmt.Errorf("--sut %q is not an IPv4 ip:port or ip", s)
		}
		sut = append(sut, ap)
	}
	return sut, nil
}

// parseReplay checks the replay addresses given with siptwin gen -v against
// the capture's agents. The names are those of siptwin run -v: an agent's
// address ("a"), its SUT address ("sa"), or "sut" for every SUT address.
func parseReplay(replay map[string]string, agents []*agentInfo) (map[string]netip.AddrPort, error) {
	names := []string{"sut"}
	for _, a := range agents {
		names = append(names, bindVar(a.name), sutVar(a.name))
	}
	addrs := map[string]netip.AddrPort{}
	for _, name := range slices.Sorted(maps.Keys(replay)) {
		if !slices.Contains(names, name) {
			return nil, fmt.Errorf("-v %s: no such name in this capture (names: %s)", name, strings.Join(names, ", "))
		}
		ap, err := netip.ParseAddrPort(replay[name])
		if err != nil || !ap.Addr().Is4() {
			return nil, fmt.Errorf("-v %s=%s: want an IPv4 ip:port", name, replay[name])
		}
		addrs[name] = ap
	}
	return addrs, nil
}

func (s sutAddrs) has(ap netip.AddrPort) bool {
	return slices.ContainsFunc(s, func(a netip.AddrPort) bool {
		return a.Addr() == ap.Addr() && (a.Port() == 0 || a.Port() == ap.Port())
	})
}

// agentInfo is an endpoint siptwin plays.
type agentInfo struct {
	name   string         // "alice" or "bob"
	addr   netip.AddrPort // its address in the capture
	remote netip.AddrPort // the SUT address it talked to
	flow   *flow
}

// step is one message, seen from the agent that sends or receives it.
type step struct {
	msg   Message
	agent *agentInfo
	sent  bool   // the agent sent it; otherwise the agent receives it
	name  string // the Lua global that holds it, when later code refers to it
	used  bool   // later code refers to it
}

// agentNames are given in order of first appearance; v1 handles one call
// with 1 or 2 legs.
var agentNames = []string{"alice", "bob"}

// bindVar and sutVar name the vars that set an agent's addresses (siptwin
// run -v and gen -v): its first letter, "a" for alice, and "s" plus that
// letter, "sa" for the SUT address alice talks to. The agent names start
// with different letters.
func bindVar(agent string) string { return agent[:1] }
func sutVar(agent string) string  { return "s" + agent[:1] }

// buildSteps finds the agents (every endpoint that talks to the SUT) and
// turns each message that crosses the SUT boundary into a step. Messages
// inside the SUT (both ends are SUT addresses) or beyond it (neither end
// is) are skipped: captures taken on a platform often show such hops.
func buildSteps(msgs []Message, sut sutAddrs) (agents []*agentInfo, steps []*step, skipped []int, err error) {
	byAddr := map[netip.AddrPort]*agentInfo{}
	for _, m := range msgs {
		fromSUT, toSUT := sut.has(m.Src), sut.has(m.Dst)
		if fromSUT == toSUT {
			skipped = append(skipped, m.Frame)
			continue
		}
		addr, sutAddr, sent := m.Src, m.Dst, true
		if fromSUT {
			addr, sutAddr, sent = m.Dst, m.Src, false
		}
		a := byAddr[addr]
		if a == nil {
			if len(agents) == len(agentNames) {
				return nil, nil, nil, fmt.Errorf("frame %d: a third endpoint (%s) talks to the SUT; siptwin gen handles one call with 1 or 2 legs", m.Frame, addr)
			}
			a = &agentInfo{name: agentNames[len(agents)], addr: addr, remote: sutAddr, flow: &flow{branches: map[string]*step{}}}
			agents = append(agents, a)
			byAddr[addr] = a
		}
		steps = append(steps, &step{msg: m, agent: a, sent: sent})
	}
	if len(steps) == 0 {
		return nil, nil, nil, fmt.Errorf("no message goes to or from the SUT (check --sut)")
	}
	nameSteps(steps)
	return agents, steps, skipped, nil
}

// nameSteps gives every step a unique global name:
// <agent>_<method or status>[_<CSeq method>][_<n>], such as bob_invite,
// alice_200_invite and bob_invite_2.
func nameSteps(steps []*step) {
	seen := map[string]int{}
	for _, s := range steps {
		m := s.msg.SIP
		base := s.agent.name + "_" + strings.ToLower(m.Method())
		if !m.IsRequest() {
			_, method := m.CSeq()
			base = s.agent.name + "_" + strconv.Itoa(m.StatusCode()) + "_" + strings.ToLower(method)
		}
		seen[base]++
		s.name = base
		if n := seen[base]; n > 1 {
			s.name += "_" + strconv.Itoa(n)
		}
	}
}
