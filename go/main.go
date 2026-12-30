// go-peer runs the go-libp2p Noise transport directly over the runner's pipes.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
)

// stdio provides the net.Conn interface without opening a network listener.
type stdio struct{}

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

func echo(conn io.ReadWriter) error {
	octets := make([]byte, 256)
	for i := range octets {
		octets[i] = byte(i)
	}
	for i, want := range [][]byte{[]byte("ethlib"), octets, bytes.Repeat([]byte("noise-xx"), 512)} {
		got := make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil {
			return fmt.Errorf("round %d read: %w", i+1, err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("round %d plaintext mismatch", i+1)
		}
		if _, err := conn.Write(got); err != nil {
			return fmt.Errorf("round %d write: %w", i+1, err)
		}
	}
	return nil
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "vector" {
		return vector(os.Stdin, os.Stdout)
	}
	if len(os.Args) != 3 || (os.Args[1] != "initiator" && os.Args[1] != "responder") {
		return errors.New("usage: go-peer vector | <initiator|responder> <expected-remote-peer-id>")
	}
	expected, err := peer.Decode(os.Args[2])
	if err != nil {
		return fmt.Errorf("expected peer ID: %w", err)
	}

	// Public test fixture only. The transport generates its own Noise keys.
	secret := make([]byte, 32)
	secret[31] = 2
	key, err := crypto.UnmarshalSecp256k1PrivateKey(secret)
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
	conn, err := handshake(context.Background(), stdio{}, expected)
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	defer conn.Close()
	if conn.RemotePeer() != expected {
		return fmt.Errorf("authenticated %s, expected %s", conn.RemotePeer(), expected)
	}
	if err := echo(conn); err != nil {
		return err
	}
	return json.NewEncoder(os.Stderr).Encode(map[string]string{
		"local_peer":  conn.LocalPeer().String(),
		"remote_peer": conn.RemotePeer().String(),
	})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
