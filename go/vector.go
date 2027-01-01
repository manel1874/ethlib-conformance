package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/flynn/noise"
	"github.com/libp2p/go-libp2p/core/peer"
)

type vectorPeer struct {
	*noise.HandshakeState
	id       peer.ID
	payload  []byte
	observer interface{ XXCheckpoint() []byte }
}

func vectorStatic(static []byte) (noise.DHKey, error) {
	if len(static) != 32 {
		return noise.DHKey{}, errors.New("expected a 32-byte static input")
	}
	return noise.DH25519.GenerateKeypair(bytes.NewReader(static))
}

// Only vector modes supply deterministic static and ephemeral Noise keys.
func vectorState(initiator bool, fields [][]byte, auth bool) (*vectorPeer, error) {
	static, ephemeral, prologue := fields[0], fields[1], fields[2]
	if len(ephemeral) != 32 {
		return nil, errors.New("expected a 32-byte ephemeral input")
	}
	key, err := vectorStatic(static)
	if err != nil {
		return nil, err
	}
	p := new(vectorPeer)
	if auth {
		prologue = nil
		scalar := byte(2)
		if initiator {
			scalar = 1
		}
		p.payload, p.id, err = signedPayload(scalar, key.Public, fields[2])
		if err != nil {
			return nil, err
		}
	}
	p.HandshakeState, err = noise.NewHandshakeState(noise.Config{
		Initiator:     initiator,
		Pattern:       noise.HandshakeXX,
		CipherSuite:   noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		StaticKeypair: key,
		Random:        bytes.NewReader(ephemeral),
		Prologue:      prologue,
	})
	if err != nil {
		return nil, err
	}
	if auth {
		var ok bool
		p.observer, ok = any(p.HandshakeState).(interface{ XXCheckpoint() []byte })
		if !ok {
			return nil, errors.New("run make build-go for native checkpoints")
		}
	}
	return p, nil
}

func readRecords(in io.Reader, n int) ([][]byte, error) {
	input := make([][]byte, n)
	for i := range input {
		var n uint16
		if err := binary.Read(in, binary.BigEndian, &n); err != nil {
			return nil, err
		}
		input[i] = make([]byte, n)
		if _, err := io.ReadFull(in, input[i]); err != nil {
			return nil, err
		}
	}
	return input, nil
}

func vector(in io.Reader, out io.Writer, auth bool) error {
	n := 12
	if auth {
		n = 9 // Both libp2p endpoints produce their own handshake payloads.
	}
	input, err := readRecords(in, n)
	if err != nil {
		return err
	}
	writer, err := vectorState(true, input[:3], auth)
	if err != nil {
		return err
	}
	reader, err := vectorState(false, input[3:6], auth)
	if err != nil {
		return err
	}

	// Message 3 yields the two directional cipher states at each endpoint.
	var iTx, iRx, rTx, rRx *noise.CipherState
	var records, identities [][]byte
	payloads := input[6:9]
	if auth {
		payloads = [][]byte{nil, reader.payload, writer.payload}
	}
	for i, plain := range payloads {
		var wire, received []byte
		wire, iTx, iRx, err = writer.WriteMessage(nil, plain)
		if err != nil {
			return err
		}
		received, rRx, rTx, err = reader.ReadMessage(nil, wire)
		if err != nil {
			return err
		}
		if !bytes.Equal(plain, received) {
			return fmt.Errorf("handshake payload %d differs", i+1)
		}
		records = append(records, wire)
		if auth {
			records = append(records, bytes.Clone(writer.observer.XXCheckpoint()), bytes.Clone(reader.observer.XXCheckpoint()))
			if i > 0 {
				id, err := verifyPayload(received, reader.PeerStatic(), writer.id)
				if err != nil {
					return fmt.Errorf("message %d: %w", i+1, err)
				}
				identities = append(identities, received, []byte(id))
			}
		}
		writer, reader = reader, writer
	}
	if auth {
		records = append(records, identities...)
	} else {
		records = append(records, writer.ChannelBinding(), reader.ChannelBinding())
	}

	// The responder sends the first and third transport records.
	for i, plain := range input[n-3:] {
		tx, rx := rTx, iRx
		if i == 1 {
			tx, rx = iTx, rRx
		}
		wire, err := tx.Encrypt(nil, nil, plain)
		if err != nil {
			return err
		}
		received, err := rx.Decrypt(nil, nil, wire)
		if err != nil {
			return err
		}
		if !bytes.Equal(plain, received) {
			return fmt.Errorf("transport payload %d differs", i+1)
		}
		records = append(records, wire)
	}
	return writeRecords(out, records)
}

func writeRecords(out io.Writer, records [][]byte) error {
	for _, record := range records {
		if len(record) > math.MaxUint16 {
			return errors.New("vector record too long")
		}
		if err := binary.Write(out, binary.BigEndian, uint16(len(record))); err != nil {
			return err
		}
		if _, err := out.Write(record); err != nil {
			return err
		}
	}
	return nil
}
