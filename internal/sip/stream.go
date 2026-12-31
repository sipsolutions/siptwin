package sip

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
)

// ReadMessage reads the next message of a TCP or TLS stream, where
// Content-Length says where the body ends (RFC 3261 section 18.3). It
// returns the bytes as they came, for Parse, which may still refuse them.
// A line end between messages, such as a keepalive, comes back on its own.
//
// The error is io.EOF when the stream ends between two messages. Any other
// error comes with the bytes read so far, and the stream is of no more
// use: nothing says where the next message starts.
func ReadMessage(r *bufio.Reader) ([]byte, error) {
	var b []byte
	length := ""
	for {
		line, err := r.ReadBytes('\n')
		b = append(b, line...)
		if err == io.EOF && len(b) > 0 {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return b, err
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			break
		}
		if name, value, _ := strings.Cut(string(line), ":"); length == "" && CanonicalName(name) == "content-length" {
			length = strings.TrimSpace(value)
		}
	}
	if len(b) <= len("\r\n") {
		return b, nil
	}
	if length == "" {
		return b, errors.New("no Content-Length")
	}
	n, err := parseContentLength(length)
	if err != nil {
		return b, err
	}
	body, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err == nil && len(body) < n {
		err = io.ErrUnexpectedEOF
	}
	return append(b, body...), err
}
