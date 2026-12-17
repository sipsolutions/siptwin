package sip

import (
	"fmt"
	"net/netip"
)

// NewResponse builds a response to req as RFC 3261 section 8.2.6 describes:
//
//   - Via, From, To, Call-ID and CSeq are copied from the request, in the
//     request's order.
//   - toTag is added to To when the request's To has no tag, except on 100.
//   - Record-Route is copied on 101-299 responses to INVITE.
//
// The response has no Contact, no body and no Content-Length; the caller
// adds them.
func NewResponse(req *Message, code int, reason, toTag string) *Message {
	if reason == "" {
		reason = ReasonPhrase(code)
	}
	resp := &Message{StartLine: fmt.Sprintf("SIP/2.0 %d %s", code, reason)}
	for _, h := range req.Headers {
		switch CanonicalName(h.Name) {
		case "via", "from", "call-id", "cseq":
			resp.Headers = append(resp.Headers, h)
		case "to":
			if _, hasTag := HeaderParam(h.Value, "tag"); !hasTag && code != 100 && toTag != "" {
				h = Header{Name: h.Name, Value: h.Value + ";tag=" + toTag}
			}
			resp.Headers = append(resp.Headers, h)
		case "record-route":
			if EstablishesDialog(req, code) {
				resp.Headers = append(resp.Headers, h)
			}
		}
	}
	return resp
}

// NewReply builds the response a UA sends by default, as the script's
// reply() does: NewResponse, plus a Contact for local when the response
// can create a dialog. gen builds it too, to write only what differs.
func NewReply(req *Message, code int, reason, toTag string, local netip.AddrPort) *Message {
	resp := NewResponse(req, code, reason, toTag)
	if EstablishesDialog(req, code) {
		resp.Add("Contact", fmt.Sprintf("<sip:%s>", local))
	}
	return resp
}

// EstablishesDialog reports whether a response with this code to req can
// create a dialog, and so needs a Contact (RFC 3261 section 12.1.1).
func EstablishesDialog(req *Message, code int) bool {
	return req.Method() == "INVITE" && code > 100 && code < 300
}

// ReasonPhrase returns the usual reason phrase for a status code.
func ReasonPhrase(code int) string {
	if reason, ok := reasonPhrases[code]; ok {
		return reason
	}
	return "Unknown"
}

var reasonPhrases = map[int]string{
	100: "Trying",
	180: "Ringing",
	181: "Call Is Being Forwarded",
	182: "Queued",
	183: "Session Progress",
	199: "Early Dialog Terminated",
	200: "OK",
	202: "Accepted",
	204: "No Notification",
	300: "Multiple Choices",
	301: "Moved Permanently",
	302: "Moved Temporarily",
	305: "Use Proxy",
	380: "Alternative Service",
	400: "Bad Request",
	401: "Unauthorized",
	402: "Payment Required",
	403: "Forbidden",
	404: "Not Found",
	405: "Method Not Allowed",
	406: "Not Acceptable",
	407: "Proxy Authentication Required",
	408: "Request Timeout",
	410: "Gone",
	413: "Request Entity Too Large",
	414: "Request-URI Too Long",
	415: "Unsupported Media Type",
	416: "Unsupported URI Scheme",
	420: "Bad Extension",
	421: "Extension Required",
	422: "Session Interval Too Small",
	423: "Interval Too Brief",
	480: "Temporarily Unavailable",
	481: "Call/Transaction Does Not Exist",
	482: "Loop Detected",
	483: "Too Many Hops",
	484: "Address Incomplete",
	485: "Ambiguous",
	486: "Busy Here",
	487: "Request Terminated",
	488: "Not Acceptable Here",
	489: "Bad Event",
	491: "Request Pending",
	493: "Undecipherable",
	500: "Server Internal Error",
	501: "Not Implemented",
	502: "Bad Gateway",
	503: "Service Unavailable",
	504: "Server Time-out",
	505: "Version Not Supported",
	513: "Message Too Large",
	580: "Precondition Failure",
	600: "Busy Everywhere",
	603: "Decline",
	604: "Does Not Exist Anywhere",
	606: "Not Acceptable",
}
