package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/flynn/noise"
)

// Replay the public noise-c fixture through go-libp2p's raw Noise dependency.
// Only this mode supplies a deterministic source for the ephemeral key.
func vectorState(initiator bool, static, ephemeral, prologue []byte) (*noise.HandshakeState, error) {
	if len(static) != 32 || len(ephemeral) != 32 {
		return nil, errors.New("expected 32-byte vector keys")
	}
	key, err := noise.DH25519.GenerateKeypair(bytes.NewReader(static))
	if err != nil {
		return nil, err
	}
	return noise.NewHandshakeState(noise.Config{
		Initiator:     initiator,
		Pattern:       noise.HandshakeXX,
		CipherSuite:   noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		StaticKeypair: key,
		Random:        bytes.NewReader(ephemeral),
		Prologue:      prologue,
	})
}

func vector(in io.Reader, out io.Writer) error {
	var input [12][]byte
	for i := range input {
		var n uint16
		if err := binary.Read(in, binary.BigEndian, &n); err != nil {
			return err
		}
		input[i] = make([]byte, n)
		if _, err := io.ReadFull(in, input[i]); err != nil {
			return err
		}
	}
	writer, err := vectorState(true, input[0], input[1], input[2])
	if err != nil {
		return err
	}
	reader, err := vectorState(false, input[3], input[4], input[5])
	if err != nil {
		return err
	}

	// Message 3 yields the two directional cipher states at each endpoint.
	var iTx, iRx, rTx, rRx *noise.CipherState
	var records [8][]byte
	for i, plain := range input[6:9] {
		records[i], iTx, iRx, err = writer.WriteMessage(nil, plain)
		if err != nil {
			return err
		}
		var received []byte
		received, rRx, rTx, err = reader.ReadMessage(nil, records[i])
		if err != nil {
			return err
		}
		if !bytes.Equal(plain, received) {
			return fmt.Errorf("handshake payload %d differs", i+1)
		}
		writer, reader = reader, writer
	}
	records[3], records[4] = writer.ChannelBinding(), reader.ChannelBinding()

	// The responder sends the first and third transport records.
	for i, plain := range input[9:] {
		tx, rx := rTx, iRx
		if i == 1 {
			tx, rx = iTx, rRx
		}
		records[5+i], err = tx.Encrypt(nil, nil, plain)
		if err != nil {
			return err
		}
		received, err := rx.Decrypt(nil, nil, records[5+i])
		if err != nil {
			return err
		}
		if !bytes.Equal(plain, received) {
			return fmt.Errorf("transport payload %d differs", i+1)
		}
	}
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
