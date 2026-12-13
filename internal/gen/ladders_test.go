package gen

// Test captures, written as ladders. Messages use LF line ends and
// "Content-Length: N"; the test turns them into real datagrams.

const (
	alice  = "10.0.0.1:5060"
	sut    = "10.0.0.2:5060"
	sutB   = "10.0.0.2:5080" // the SUT's second leg, as with FreeSWITCH profiles
	bob    = "10.0.0.3:5060"
	rtpA   = "10.0.0.1:40000"
	rtpSUT = "10.0.0.2:50000"
)

type packet struct {
	ms       int // time since the start of the capture
	src, dst string
	text     string // a SIP message, or anything else (RTP)
}

// basicCall: alice calls through the SUT, which record-routes; the capture
// also holds an OPTIONS ping, RTP and a retransmitted 200.
var basicCall = []packet{
	{0, alice, sut, `INVITE sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1;rport
Max-Forwards: 70
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-1@10.0.0.1
CSeq: 1 INVITE
Contact: <sip:alice@10.0.0.1:5060>
X-Test-Id: t-42
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 1 1 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.1
t=0 0
m=audio 40000 RTP/AVP 0 101
a=rtpmap:101 telephone-event/8000
`},
	{2, sut, alice, `SIP/2.0 100 Trying
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1;rport=5060
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-1@10.0.0.1
CSeq: 1 INVITE
Content-Length: N

`},
	{120, sut, alice, `SIP/2.0 180 Ringing
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1;rport=5060
Record-Route: <sip:10.0.0.2;lr>
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=sut-tag
Call-ID: call-1@10.0.0.1
CSeq: 1 INVITE
Contact: <sip:sut-c1@10.0.0.2:5060>
Content-Length: N

`},
	{300, sut, alice, `OPTIONS sip:alice@10.0.0.1:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK-ping
From: <sip:ping@10.0.0.2>;tag=p1
To: <sip:alice@10.0.0.1>
Call-ID: ping-1
CSeq: 1 OPTIONS
Content-Length: N

`},
	{1120, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1;rport=5060
Record-Route: <sip:10.0.0.2;lr>
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=sut-tag
Call-ID: call-1@10.0.0.1
CSeq: 1 INVITE
Contact: <sip:sut-c1@10.0.0.2:5060>
X-Test-Id: t-42
Content-Type: application/sdp
Content-Length: N

v=0
o=sut 7 7 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 50000 RTP/AVP 0 101
a=rtpmap:101 telephone-event/8000
`},
	{1125, alice, sut, `ACK sip:sut-c1@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a2;rport
Max-Forwards: 70
Route: <sip:10.0.0.2;lr>
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=sut-tag
Call-ID: call-1@10.0.0.1
CSeq: 1 ACK
Content-Length: N

`},
	{1130, rtpA, rtpSUT, "\x80\x00\x00\x01\x00\x00\x00\xa0\x12\x34\x56\x78\xff\xff\xff\xff"},
	{1600, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1;rport=5060
Record-Route: <sip:10.0.0.2;lr>
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=sut-tag
Call-ID: call-1@10.0.0.1
CSeq: 1 INVITE
Contact: <sip:sut-c1@10.0.0.2:5060>
X-Test-Id: t-42
Content-Type: application/sdp
Content-Length: N

v=0
o=sut 7 7 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 50000 RTP/AVP 0 101
a=rtpmap:101 telephone-event/8000
`},
	{2125, alice, sut, `BYE sip:sut-c1@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a3;rport
Max-Forwards: 70
Route: <sip:10.0.0.2;lr>
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=sut-tag
Call-ID: call-1@10.0.0.1
CSeq: 2 BYE
Content-Length: N

`},
	{2130, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a3;rport=5060
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=sut-tag
Call-ID: call-1@10.0.0.1
CSeq: 2 BYE
Content-Length: N

`},
}

// twoLegs: a B2BUA that uses port 5060 towards alice and 5080 towards bob.
// bob copies X-Call-Ref into his 200, and hangs up.
var twoLegs = []packet{
	{0, alice, sut, `INVITE sip:bob@10.0.0.2 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:bob@10.0.0.2>
Call-ID: call-a
CSeq: 1 INVITE
Contact: <sip:alice@10.0.0.1:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 1 1 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.1
t=0 0
m=audio 40000 RTP/AVP 8
`},
	{1, sut, alice, `SIP/2.0 100 Trying
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:bob@10.0.0.2>
Call-ID: call-a
CSeq: 1 INVITE
Content-Length: N

`},
	{5, sutB, bob, `INVITE sip:bob@10.0.0.3:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5080;branch=z9hG4bK-b1
Max-Forwards: 69
From: <sip:alice@10.0.0.2>;tag=b-from
To: <sip:bob@10.0.0.3>
Call-ID: call-b
CSeq: 10 INVITE
Contact: <sip:gw@10.0.0.2:5080>
X-Call-Ref: ref-77
Content-Type: application/sdp
Content-Length: N

v=0
o=gw 5 5 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 50002 RTP/AVP 8
`},
	{6, bob, sutB, `SIP/2.0 100 Trying
Via: SIP/2.0/UDP 10.0.0.2:5080;branch=z9hG4bK-b1
From: <sip:alice@10.0.0.2>;tag=b-from
To: <sip:bob@10.0.0.3>
Call-ID: call-b
CSeq: 10 INVITE
Content-Length: N

`},
	{100, bob, sutB, `SIP/2.0 180 Ringing
Via: SIP/2.0/UDP 10.0.0.2:5080;branch=z9hG4bK-b1
From: <sip:alice@10.0.0.2>;tag=b-from
To: <sip:bob@10.0.0.3>;tag=bob-tag
Call-ID: call-b
CSeq: 10 INVITE
Contact: <sip:bob@10.0.0.3:5060>
Content-Length: N

`},
	{102, sut, alice, `SIP/2.0 180 Ringing
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:bob@10.0.0.2>;tag=sut-a
Call-ID: call-a
CSeq: 1 INVITE
Contact: <sip:gw@10.0.0.2:5060>
Content-Length: N

`},
	{3100, bob, sutB, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.2:5080;branch=z9hG4bK-b1
From: <sip:alice@10.0.0.2>;tag=b-from
To: <sip:bob@10.0.0.3>;tag=bob-tag
Call-ID: call-b
CSeq: 10 INVITE
Contact: <sip:bob@10.0.0.3:5060>
X-Call-Ref: ref-77
Content-Type: application/sdp
Content-Length: N

v=0
o=bob 3 3 IN IP4 10.0.0.3
s=-
c=IN IP4 10.0.0.3
t=0 0
m=audio 30000 RTP/AVP 8
`},
	{3102, sutB, bob, `ACK sip:bob@10.0.0.3:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5080;branch=z9hG4bK-b2
Max-Forwards: 70
From: <sip:alice@10.0.0.2>;tag=b-from
To: <sip:bob@10.0.0.3>;tag=bob-tag
Call-ID: call-b
CSeq: 10 ACK
Content-Length: N

`},
	{3104, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:bob@10.0.0.2>;tag=sut-a
Call-ID: call-a
CSeq: 1 INVITE
Contact: <sip:gw@10.0.0.2:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=gw 6 6 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 50004 RTP/AVP 8
`},
	{3110, alice, sut, `ACK sip:gw@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-a2
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:bob@10.0.0.2>;tag=sut-a
Call-ID: call-a
CSeq: 1 ACK
Content-Length: N

`},
	{5110, bob, sutB, `BYE sip:gw@10.0.0.2:5080 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.3:5060;branch=z9hG4bK-b3
Max-Forwards: 70
From: <sip:bob@10.0.0.3>;tag=bob-tag
To: <sip:alice@10.0.0.2>;tag=b-from
Call-ID: call-b
CSeq: 1 BYE
Content-Length: N

`},
	{5112, sutB, bob, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.3:5060;branch=z9hG4bK-b3
From: <sip:bob@10.0.0.3>;tag=bob-tag
To: <sip:alice@10.0.0.2>;tag=b-from
Call-ID: call-b
CSeq: 1 BYE
Content-Length: N

`},
	{5114, sut, alice, `BYE sip:alice@10.0.0.1:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK-a3
Max-Forwards: 70
From: <sip:bob@10.0.0.2>;tag=sut-a
To: <sip:alice@10.0.0.1>;tag=alice-tag
Call-ID: call-a
CSeq: 2 BYE
Content-Length: N

`},
	{5120, alice, sut, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK-a3
From: <sip:bob@10.0.0.2>;tag=sut-a
To: <sip:alice@10.0.0.1>;tag=alice-tag
Call-ID: call-a
CSeq: 2 BYE
Content-Length: N

`},
}

// cancel: alice gives up while it rings.
var cancel = []packet{
	{0, alice, sut, `INVITE sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-c
CSeq: 1 INVITE
Contact: <sip:alice@10.0.0.1:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 1 1 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.1
t=0 0
m=audio 40000 RTP/AVP 0
`},
	{50, sut, alice, `SIP/2.0 180 Ringing
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-c
CSeq: 1 INVITE
Contact: <sip:x@10.0.0.2:5060>
Content-Length: N

`},
	{1050, alice, sut, `CANCEL sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-c
CSeq: 1 CANCEL
Content-Length: N

`},
	{1052, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-c
CSeq: 1 CANCEL
Content-Length: N

`},
	{1053, sut, alice, `SIP/2.0 487 Request Terminated
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-c
CSeq: 1 INVITE
Content-Length: N

`},
	{1054, alice, sut, `ACK sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-c
CSeq: 1 ACK
Content-Length: N

`},
}

// lateOffer: alice's INVITE has no SDP; the offer comes in the 200 and
// alice answers in the ACK.
var lateOffer = []packet{
	{0, alice, sut, `INVITE sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-l1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-l
CSeq: 1 INVITE
Contact: <sip:alice@10.0.0.1:5060>
Content-Length: N

`},
	{200, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-l1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-l
CSeq: 1 INVITE
Contact: <sip:x@10.0.0.2:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=sut 1 1 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 50000 RTP/AVP 8 0
`},
	{210, alice, sut, `ACK sip:x@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-l2
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-l
CSeq: 1 ACK
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 1 1 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.1
t=0 0
m=audio 40000 RTP/AVP 8
`},
	{1210, alice, sut, `BYE sip:x@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-l3
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-l
CSeq: 2 BYE
Content-Length: N

`},
	{1215, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-l3
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-l
CSeq: 2 BYE
Content-Length: N

`},
}

// platform has the shape of a real capture taken on a platform: a carrier
// calls a B2BUA that has two profiles on one IP (5060 towards the carrier,
// 5080 towards a proxy), and the capture also shows the proxy's hop to the
// far end. The B2BUA answers 180 then 183 with early media, and the
// carrier's SDP points at a separate media server. The carrier cancels.
const (
	carrier = "10.0.0.1:5060"
	b2buaA  = "10.0.0.2:5060"
	b2buaB  = "10.0.0.2:5080"
	proxy   = "10.0.0.4:5060"
	farEnd  = "10.0.0.5:5060"
)

var platform = []packet{
	{0, carrier, b2buaA, `INVITE sip:+33100000001@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>
Call-ID: call-a@10.0.0.1
CSeq: 4000 INVITE
Max-Forwards: 70
Contact: <sip:+33200000002@10.0.0.1:5060>
Supported: timer,100rel
Content-Type: application/sdp
Content-Length: N

v=0
o=carrier 1 1 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.9
t=0 0
m=audio 20000 RTP/AVP 0 8 101
a=rtpmap:101 telephone-event/8000
`},
	{2, b2buaA, carrier, `SIP/2.0 100 Trying
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>
Call-ID: call-a@10.0.0.1
CSeq: 4000 INVITE
Content-Length: N

`},
	{10, b2buaB, proxy, `INVITE sip:0100000001@10.0.0.4 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5080;rport;branch=z9hG4bK-b1
Max-Forwards: 70
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>
Call-ID: call-b
CSeq: 77 INVITE
Contact: <sip:gw@10.0.0.2:5080;transport=udp>
X-Leg-A: call-a@10.0.0.1
Content-Type: application/sdp
Content-Length: N

v=0
o=b2bua 5 5 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 30000 RTP/AVP 8 101
`},
	{12, proxy, b2buaB, `SIP/2.0 100 trying -- your call is important to us
Via: SIP/2.0/UDP 10.0.0.2:5080;rport=5080;branch=z9hG4bK-b1
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>
Call-ID: call-b
CSeq: 77 INVITE
Server: proxy
Content-Length: N

`},
	{14, proxy, farEnd, `INVITE sip:0100000001@farend SIP/2.0
Record-Route: <sip:10.0.0.4;lr;did=d1>
Via: SIP/2.0/UDP 10.0.0.4;branch=z9hG4bK-p1
Via: SIP/2.0/UDP 10.0.0.2:5080;rport=5080;branch=z9hG4bK-b1
Max-Forwards: 69
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>
Call-ID: call-b
CSeq: 77 INVITE
Content-Length: N

`},
	{500, proxy, b2buaB, `SIP/2.0 180 Ringing
Via: SIP/2.0/UDP 10.0.0.2:5080;rport=5080;branch=z9hG4bK-b1
Record-Route: <sip:10.0.0.4;lr;did=d1>
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>;tag=far-tag
Call-ID: call-b
CSeq: 77 INVITE
Contact: <sip:0100000001@10.0.0.5:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=far 9 9 IN IP4 10.0.0.6
s=-
c=IN IP4 10.0.0.6
t=0 0
m=audio 40000 RTP/AVP 8 101
`},
	{510, b2buaA, carrier, `SIP/2.0 180 Ringing
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>;tag=a-tag
Call-ID: call-a@10.0.0.1
CSeq: 4000 INVITE
Contact: <sip:+33100000001@10.0.0.2:5060>
Content-Length: N

`},
	{512, b2buaA, carrier, `SIP/2.0 183 Session Progress
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>;tag=a-tag
Call-ID: call-a@10.0.0.1
CSeq: 4000 INVITE
Contact: <sip:+33100000001@10.0.0.2:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=b2bua 6 6 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 30002 RTP/AVP 8 101
`},
	{1512, carrier, b2buaA, `CANCEL sip:+33100000001@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>
Call-ID: call-a@10.0.0.1
CSeq: 4000 CANCEL
Max-Forwards: 70
Content-Length: N

`},
	{1513, b2buaA, carrier, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>;tag=a-tag
Call-ID: call-a@10.0.0.1
CSeq: 4000 CANCEL
Content-Length: N

`},
	{1514, b2buaA, carrier, `SIP/2.0 487 Request Terminated
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>;tag=a-tag
Call-ID: call-a@10.0.0.1
CSeq: 4000 INVITE
Content-Length: N

`},
	{1515, carrier, b2buaA, `ACK sip:+33100000001@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-c1
From: <sip:+33200000002@10.0.0.1>;tag=carrier-tag
To: <sip:+33100000001@10.0.0.2>;tag=a-tag
Call-ID: call-a@10.0.0.1
CSeq: 4000 ACK
Max-Forwards: 70
Content-Length: N

`},
	{1520, b2buaB, proxy, `CANCEL sip:0100000001@10.0.0.4 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5080;rport;branch=z9hG4bK-b1
Max-Forwards: 70
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>
Call-ID: call-b
CSeq: 77 CANCEL
Content-Length: N

`},
	{1521, proxy, b2buaB, `SIP/2.0 200 canceling
Via: SIP/2.0/UDP 10.0.0.2:5080;rport=5080;branch=z9hG4bK-b1
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>;tag=p-tag
Call-ID: call-b
CSeq: 77 CANCEL
Content-Length: N

`},
	{1522, proxy, farEnd, `CANCEL sip:0100000001@farend SIP/2.0
Via: SIP/2.0/UDP 10.0.0.4;branch=z9hG4bK-p1
Max-Forwards: 70
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>
Call-ID: call-b
CSeq: 77 CANCEL
Content-Length: N

`},
	{1530, proxy, b2buaB, `SIP/2.0 487 Request Terminated
Via: SIP/2.0/UDP 10.0.0.2:5080;rport=5080;branch=z9hG4bK-b1
Record-Route: <sip:10.0.0.4;lr;did=d1>
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>;tag=far-tag
Call-ID: call-b
CSeq: 77 INVITE
Reason: Q.850;cause=31
Content-Length: N

`},
	{1531, b2buaB, proxy, `ACK sip:0100000001@10.0.0.4 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5080;rport;branch=z9hG4bK-b1
Max-Forwards: 70
From: "0200000002" <sip:0200000002@10.0.0.2>;tag=b2bua-tag
To: <sip:0100000001@10.0.0.4>;tag=far-tag
Call-ID: call-b
CSeq: 77 ACK
Content-Length: N

`},
}

// auth: the SUT challenges alice's INVITE with a 407; alice ACKs it and
// sends the INVITE again with her credentials, which the ACK of the 200
// repeats.
var auth = []packet{
	{0, alice, sut, `INVITE sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-d
CSeq: 1 INVITE
Contact: <sip:alice@10.0.0.1:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 1 1 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.1
t=0 0
m=audio 40000 RTP/AVP 0
`},
	{3, sut, alice, `SIP/2.0 407 Proxy Authentication Required
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s407
Call-ID: call-d
CSeq: 1 INVITE
Proxy-Authenticate: Digest realm="sut.example", nonce="abc123", algorithm=MD5, qop="auth"
Content-Length: N

`},
	{5, alice, sut, `ACK sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s407
Call-ID: call-d
CSeq: 1 ACK
Content-Length: N

`},
	{7, alice, sut, `INVITE sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d2
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-d
CSeq: 2 INVITE
Contact: <sip:alice@10.0.0.1:5060>
Proxy-Authorization: Digest username="alice", realm="sut.example", nonce="abc123", uri="sip:+33123456@10.0.0.2:5060", response="00112233445566778899aabbccddeeff", algorithm=MD5, qop=auth, nc=00000001, cnonce="c1"
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 1 2 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.1
t=0 0
m=audio 40000 RTP/AVP 0
`},
	{9, sut, alice, `SIP/2.0 100 Trying
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d2
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-d
CSeq: 2 INVITE
Content-Length: N

`},
	{1000, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d2
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-d
CSeq: 2 INVITE
Contact: <sip:sut-d1@10.0.0.2:5060>
Content-Type: application/sdp
Content-Length: N

v=0
o=sut 7 7 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 50000 RTP/AVP 0
`},
	{1004, alice, sut, `ACK sip:sut-d1@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d3
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-d
CSeq: 2 ACK
Proxy-Authorization: Digest username="alice", realm="sut.example", nonce="abc123", uri="sip:+33123456@10.0.0.2:5060", response="00112233445566778899aabbccddeeff", algorithm=MD5, qop=auth, nc=00000001, cnonce="c1"
Content-Length: N

`},
	{2004, alice, sut, `BYE sip:sut-d1@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d4
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-d
CSeq: 3 BYE
Content-Length: N

`},
	{2006, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d4
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-d
CSeq: 3 BYE
Content-Length: N

`},
}

// prack: the SUT sends its 183 reliably (RFC 3262), and alice acknowledges
// it with a PRACK whose RAck names the 183's RSeq and CSeq.
var prack = []packet{
	{0, alice, sut, `INVITE sip:+33123456@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p1
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>
Call-ID: call-p
CSeq: 1 INVITE
Contact: <sip:alice@10.0.0.1:5060>
Supported: 100rel
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 1 1 IN IP4 10.0.0.1
s=-
c=IN IP4 10.0.0.1
t=0 0
m=audio 40000 RTP/AVP 0
`},
	{100, sut, alice, `SIP/2.0 183 Session Progress
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-p
CSeq: 1 INVITE
Contact: <sip:x@10.0.0.2:5060>
Require: 100rel
RSeq: 1
Content-Type: application/sdp
Content-Length: N

v=0
o=sut 1 1 IN IP4 10.0.0.2
s=-
c=IN IP4 10.0.0.2
t=0 0
m=audio 50000 RTP/AVP 0
`},
	{110, alice, sut, `PRACK sip:x@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p2
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-p
CSeq: 2 PRACK
RAck: 1 1 INVITE
Content-Length: N

`},
	{115, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p2
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-p
CSeq: 2 PRACK
Content-Length: N

`},
	{600, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p1
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-p
CSeq: 1 INVITE
Contact: <sip:x@10.0.0.2:5060>
Content-Length: N

`},
	{610, alice, sut, `ACK sip:x@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p3
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-p
CSeq: 1 ACK
Content-Length: N

`},
	{1110, alice, sut, `BYE sip:x@10.0.0.2:5060 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p4
Max-Forwards: 70
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-p
CSeq: 3 BYE
Content-Length: N

`},
	{1115, sut, alice, `SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p4
From: <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=s1
Call-ID: call-p
CSeq: 3 BYE
Content-Length: N

`},
}
