// go-peer runs the go-libp2p Noise transport directly over the runner's pipes.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
)

// stdio provides the net.Conn interface without opening a network listener.
type stdio struct{ hashes []string }

// The instrumented build calls this after each successful Noise message.
func (s *stdio) RecordNoiseHash(h []byte) {
	s.hashes = append(s.hashes, hex.EncodeToString(h))
}

func (stdio) Read(b []byte) (int, error)         { return os.Stdin.Read(b) }
func (stdio) Write(b []byte) (int, error)        { return os.Stdout.Write(b) }
func (stdio) Close() error                       { return errors.Join(os.Stdin.Close(), os.Stdout.Close()) }
func (stdio) LocalAddr() net.Addr                { return &net.UnixAddr{Name: "go-peer", Net: "unix"} }
func (stdio) RemoteAddr() net.Addr               { return &net.UnixAddr{Name: "runner", Net: "unix"} }
func (stdio) SetReadDeadline(t time.Time) error  { return os.Stdin.SetReadDeadline(t) }
func (stdio) SetWriteDeadline(t time.Time) error { return os.Stdout.SetWriteDeadline(t) }
func (s stdio) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}

func echo(conn io.ReadWriter, sizes []string) error {
	octets := make([]byte, 256)
	for i := range octets {
		octets[i] = byte(i)
	}
	rounds := [][]byte{[]byte("ethlib"), octets, bytes.Repeat([]byte("noise-xx"), 512)}
	if len(sizes) > 0 {
		rounds = nil
		for _, arg := range sizes {
			n, err := strconv.Atoi(arg)
			if err != nil || n < 1 || n > 131039 {
				return fmt.Errorf("invalid transport size %q", arg)
			}
			b := make([]byte, n)
			for i := range b {
				b[i] = byte((i + n) % 251)
			}
			rounds = append(rounds, b)
		}
	}
	for i, want := range rounds {
		got := make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil {
			return fmt.Errorf("round %d read: %w", i+1, err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("round %d plaintext mismatch", i+1)
		}
		if n, err := conn.Write(got); err != nil {
			return fmt.Errorf("round %d write: %w", i+1, err)
		} else if n != len(got) {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Fixed signing identities are public test fixtures.
func fixtureKey(scalar byte) (crypto.PrivKey, error) {
	secret := make([]byte, 32)
	secret[31] = scalar
	return crypto.UnmarshalSecp256k1PrivateKey(secret)
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "identity-checks" {
		return identityChecks(os.Stdin, os.Stdout)
	}
	if len(os.Args) == 2 && (os.Args[1] == "vector" || os.Args[1] == "auth-vector") {
		return vector(os.Stdin, os.Stdout, os.Args[1] == "auth-vector")
	}
	var sizes []string
	if len(os.Args) >= 5 && os.Args[3] == "--transport" {
		sizes = os.Args[4:]
	}
	if (len(os.Args) != 3 && sizes == nil) || (os.Args[1] != "initiator" && os.Args[1] != "responder") {
		return errors.New("usage: go-peer vector | auth-vector | identity-checks | <initiator|responder> <expected-remote-peer-id> [--transport SIZE ...]")
	}
	expected, err := peer.Decode(os.Args[2])
	if err != nil {
		return fmt.Errorf("expected peer ID: %w", err)
	}

	key, err := fixtureKey(2)
	if err != nil {
		return err
	}
	transport, err := noise.New(noise.ID, key, nil)
	if err != nil {
		return err
	}
	handshake := transport.SecureInbound
	if os.Args[1] == "initiator" {
		handshake = transport.SecureOutbound
	}
	pipes := new(stdio)
	conn, err := handshake(context.Background(), pipes, expected)
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	defer conn.Close()
	if conn.RemotePeer() != expected {
		return fmt.Errorf("authenticated %s, expected %s", conn.RemotePeer(), expected)
	}
	if err := echo(conn, sizes); err != nil {
		return err
	}
	report := map[string]any{
		"local_peer":  conn.LocalPeer().String(),
		"remote_peer": conn.RemotePeer().String(),
	}
	if pipes.hashes != nil {
		if len(pipes.hashes) != 3 {
			return fmt.Errorf("expected three handshake hashes, got %d", len(pipes.hashes))
		}
		report["handshake_hashes"] = pipes.hashes
		report["handshake_hash"] = pipes.hashes[2]
	}
	return json.NewEncoder(os.Stderr).Encode(report)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
