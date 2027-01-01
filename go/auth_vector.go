package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise/pb"
	"google.golang.org/protobuf/proto"
)

const signaturePrefix = "noise-libp2p-static-key:"

func signedStatic(static []byte) []byte {
	return append([]byte(signaturePrefix), static...)
}

// The vector harness drives flynn/noise directly. Use go-libp2p's key types
// and protobuf schema for the libp2p payload inside each encrypted message.
func signedPayload(scalar byte, static, extension []byte) ([]byte, peer.ID, error) {
	var payload pb.NoiseHandshakePayload
	switch {
	case len(extension) == 1 && extension[0] == 0:
		// Omit field 4. A present empty extension is encoded separately.
	case len(extension) > 0 && extension[0] == 1:
		payload.Extensions = new(pb.NoiseExtensions)
		if err := proto.Unmarshal(extension[1:], payload.Extensions); err != nil {
			return nil, "", err
		}
	default:
		return nil, "", errors.New("invalid extension presence marker")
	}
	key, err := fixtureKey(scalar)
	if err != nil {
		return nil, "", err
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	payload.IdentityKey, err = crypto.MarshalPublicKey(key.GetPublic())
	if err != nil {
		return nil, "", err
	}
	payload.IdentitySig, err = key.Sign(signedStatic(static))
	if err != nil {
		return nil, "", err
	}
	encoded, err := proto.Marshal(&payload)
	return encoded, id, err
}

type payloadIdentity struct {
	key       crypto.PubKey
	id        peer.ID
	signature []byte
}

func decodeIdentity(data []byte) (payloadIdentity, error) {
	var payload pb.NoiseHandshakePayload
	if err := proto.Unmarshal(data, &payload); err != nil {
		return payloadIdentity{}, err
	}
	key, err := crypto.UnmarshalPublicKey(payload.IdentityKey)
	if err != nil {
		return payloadIdentity{}, err
	}
	id, err := peer.IDFromPublicKey(key)
	if err != nil {
		return payloadIdentity{}, err
	}
	return payloadIdentity{key, id, payload.IdentitySig}, nil
}

func verifyPayload(data, remoteStatic []byte, expected peer.ID) (peer.ID, error) {
	p, err := decodeIdentity(data)
	if err != nil {
		return "", err
	}
	if p.id != expected {
		return "", fmt.Errorf("remote peer %s, expected %s", p.id, expected)
	}
	ok, err := p.key.Verify(signedStatic(remoteStatic), p.signature)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("invalid Noise identity signature")
	}
	return p.id, nil
}

// Check each public fixture signature offline. Keep the signature fixed and
// compare the original association, the other static key and the other identity.
func identityChecks(in io.Reader, out io.Writer) error {
	input, err := readRecords(in, 4)
	if err != nil {
		return err
	}
	var identities [2]payloadIdentity
	var messages [2][]byte
	for i := range identities {
		static, err := vectorStatic(input[2*i])
		if err != nil {
			return err
		}
		messages[i] = signedStatic(static.Public)
		identities[i], err = decodeIdentity(input[2*i+1])
		if err != nil {
			return err
		}
	}
	var records [][]byte
	for i, own := range identities {
		checks := []struct {
			key     crypto.PubKey
			message []byte
		}{
			{own.key, messages[i]},
			{own.key, messages[1-i]},
			{identities[1-i].key, messages[i]},
		}
		flags := make([]byte, len(checks))
		for j, check := range checks {
			ok, err := check.key.Verify(check.message, own.signature)
			if err != nil {
				return fmt.Errorf("identity %d check %d: %w", i, j, err)
			}
			if ok {
				flags[j] = 1
			}
		}
		records = append(records, []byte(own.id), flags)
	}
	return writeRecords(out, records)
}
