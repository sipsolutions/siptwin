package sip

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// maxStreamMessage bounds what ReadMessage keeps while it looks for the
// end of a message.
const maxStreamMessage = 1 << 20

// ReadMessage reads the next message of a TCP or TLS stream, where
// Content-Length says where the body ends (RFC 3261 section 18.3). It
// returns the bytes as they came, for Parse, which may still refuse them.
// Line ends between messages, such as keepalives, come back on their own.
//
// The error is io.EOF when the stream ends between two messages. Any other
// error comes with the bytes read so far, and the stream is of no more
// use: nothing says where the next message starts.
func ReadMessage(r *bufio.Reader) ([]byte, error) {
	if _, err := r.Peek(1); err != nil {
		return nil, err
	}
	if b := readLineEnds(r); len(b) > 0 {
		return b, nil
	}

	var b []byte
	for !bytes.HasSuffix(b, []byte("\n\r\n")) && !bytes.HasSuffix(b, []byte("\n\n")) {
		if len(b) == maxStreamMessage {
			return b, fmt.Errorf("no end of headers in %d bytes", len(b))
		}
		c, err := r.ReadByte()
		if err != nil {
			return b, cutShort(err)
		}
		b = append(b, c)
	}

	n, err := streamContentLength(b)
	if err != nil {
		return b, err
	}
	if n > maxStreamMessage-len(b) {
		return b, fmt.Errorf("body of %d bytes is too large", n)
	}
	body := make([]byte, n)
	read, err := io.ReadFull(r, body)
	return append(b, body[:read]...), cutShort(err)
}

// readLineEnds returns the line ends already received, without waiting
// for more.
func readLineEnds(r *bufio.Reader) []byte {
	received, _ := r.Peek(r.Buffered())
	b := bytes.Clone(received[:len(received)-len(bytes.TrimLeft(received, "\r\n"))])
	_, _ = r.Discard(len(b))
	return b
}

// cutShort turns the end of the stream inside a message into an error of
// its own.
func cutShort(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

var foldedLine = regexp.MustCompile(`\r?\n[ \t]+`)

// streamContentLength returns the Content-Length of a header block. It
// reads the lines itself, because a message that Parse refuses still has
// to be passed over.
func streamContentLength(head []byte) (int, error) {
	for line := range strings.Lines(foldedLine.ReplaceAllString(string(head), " ")) {
		if name, value, ok := strings.Cut(line, ":"); ok && CanonicalName(name) == "content-length" {
			return parseContentLength(strings.TrimSpace(value))
		}
	}
	return 0, errors.New("no Content-Length")
}
