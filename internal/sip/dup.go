package sip

// DupFilter recognises retransmissions: a datagram byte-identical to one
// already received from the same source. The agent uses it at run time
// and gen uses it on captures, so both agree on what a retransmission is.
//
// A DupFilter is not safe for concurrent use.
type DupFilter struct {
	seen map[string]bool
}

func NewDupFilter() *DupFilter {
	return &DupFilter{seen: make(map[string]bool)}
}

// Seen records the datagram and reports whether it was already seen from
// that source.
func (f *DupFilter) Seen(src string, datagram []byte) bool {
	key := src + "\x00" + string(datagram)
	if f.seen[key] {
		return true
	}
	f.seen[key] = true
	return false
}
