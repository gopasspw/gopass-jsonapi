package jsonapi

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

type messageType struct {
	Type string `json:"type"`
}

type queryMessage struct {
	Query string `json:"query"`
}

type queryHostMessage struct {
	Host string `json:"host"`
}

type getLoginMessage struct {
	Entry string `json:"entry"`
}

type copyToClipboardMessage struct {
	Entry string `json:"entry"`
	Key   string `json:"key"`
}

type loginResponse struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type getDataMessage struct {
	Entry string `json:"entry"`
}

type getVersionMessage struct {
	Version string `json:"version"`
	Major   uint64 `json:"major"`
	Minor   uint64 `json:"minor"`
	Patch   uint64 `json:"patch"`
}

type createEntryMessage struct {
	Name           string `json:"entry_name"`
	Login          string `json:"login"`
	Password       string `json:"password"`
	PasswordLength int    `json:"length"`
	Generate       bool   `json:"generate"`
	UseSymbols     bool   `json:"use_symbols"`
}

type statusResponse struct {
	Status string `json:"status"`
}

type errorResponse struct {
	Error string `json:"error"`
}

const (
	// maxMessageSize is the largest request that is accepted. Requests of
	// browser extensions are far smaller than that.
	maxMessageSize = 16 << 20
	// eagerAllocLimit bounds the initial single-shot buffer allocation in
	// readRequest so a truncated 4-byte header claiming 16 MiB cannot force an
	// immediate multi-megabyte allocation before payload bytes arrive.
	eagerAllocLimit = 64 << 10
)

func readRequest(r io.Reader) ([]byte, error) {
	// A read may return less than what was asked for, e.g. if a message is
	// larger than a buffer of the pipe it comes through. Read until the
	// header and the message are complete.
	var lenBytes [4]byte
	if _, err := io.ReadFull(r, lenBytes[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("not enough bytes read to determine message size")
		}

		return nil, eofReturn(err)
	}

	length, err := getMessageLength(lenBytes[:])
	if err != nil {
		return nil, err
	}

	if length > maxMessageSize {
		return nil, fmt.Errorf("message of %d bytes is too large", length)
	}

	if length == 0 {
		return []byte{}, nil
	}

	return readPayload(r, length)
}

func readPayload(r io.Reader, length uint32) ([]byte, error) {
	if length <= eagerAllocLimit {
		msgBytes := make([]byte, int(length))
		if _, err := io.ReadFull(r, msgBytes); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("incomplete message read")
			}

			return nil, err
		}

		return msgBytes, nil
	}

	msgBytes, err := io.ReadAll(io.LimitReader(r, int64(length)))
	if err != nil {
		return nil, err
	}

	if uint64(len(msgBytes)) != uint64(length) {
		return nil, fmt.Errorf("incomplete message read")
	}

	return msgBytes, nil
}

func getMessageLength(msg []byte) (uint32, error) {
	if len(msg) < 4 {
		return 0, io.ErrUnexpectedEOF
	}

	return binary.NativeEndian.Uint32(msg[:4]), nil
}

func eofReturn(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}

	return err
}

func sendResponse(msg any, w io.Writer) error {
	// we can't use json.NewEncoder(w).Encode because we need to send the final
	// message length before the actual JSON
	buf, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	if err := writeMessageLength(buf, w); err != nil {
		return err
	}

	n, err := w.Write(buf)
	if err != nil {
		return fmt.Errorf("failed to write message: %w", err)
	}

	if n != len(buf) {
		return fmt.Errorf("message not fully written (wrote %d of %d)", n, len(buf))
	}

	return nil
}

func writeMessageLength(msg []byte, w io.Writer) error {
	if uint64(len(msg)) > math.MaxUint32 {
		return fmt.Errorf("response message of %d bytes exceeds 32-bit length prefix", len(msg))
	}

	var header [4]byte
	binary.NativeEndian.PutUint32(header[:], uint32(len(msg))) //nolint:gosec // length checked against math.MaxUint32 above

	n, err := w.Write(header[:])
	if err != nil {
		return fmt.Errorf("failed to write message length: %w", err)
	}

	if n != len(header) {
		return fmt.Errorf("message length not fully written (wrote %d of %d)", n, len(header))
	}

	return nil
}
