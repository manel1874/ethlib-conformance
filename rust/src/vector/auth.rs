//! Deterministic libp2p payloads on Snow's XX state machine.
use super::{Result, emit, exchange, read_key, read_record, start, transport};
use crate::fixture_identity;
use libp2p_identity::{Keypair, PeerId, PublicKey};
use prost::Message;
use snow::HandshakeState;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

// libp2p-noise's payload type is private. Keep field 4 as encoded NoiseExtensions
// bytes so absence and a present, empty message have distinct wire encodings.
#[derive(Message)]
struct Payload {
    #[prost(bytes, tag = "1")]
    identity_key: Vec<u8>,
    #[prost(bytes, tag = "2")]
    identity_sig: Vec<u8>,
    #[prost(bytes, optional, tag = "4")]
    extensions: Option<Vec<u8>>,
}

fn signed_message(static_public: &[u8]) -> Vec<u8> {
    [b"noise-libp2p-static-key:", static_public].concat()
}

struct Fixture {
    key: PublicKey,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl Fixture {
    fn read() -> Result<Self> {
        let public = x25519(read_key()?, X25519_BASEPOINT_BYTES);
        let payload = Payload::decode(read_record()?.as_slice())?;
        let key = PublicKey::try_decode_protobuf(&payload.identity_key)?;
        if key.key_type() != libp2p_identity::KeyType::Secp256k1 {
            return Err("expected a secp256k1 fixture identity".into());
        }
        Ok(Self {
            key,
            message: signed_message(&public),
            signature: payload.identity_sig,
        })
    }
}

// Offline only. PublicKey::verify also returns false for undecodable signatures.
// Require the original association to verify before interpreting either comparison.
pub fn identity_checks() -> Result<()> {
    let a = Fixture::read()?;
    let b = Fixture::read()?;
    for (own, other) in [(&a, &b), (&b, &a)] {
        let verified = own.key.verify(&own.message, &own.signature);
        if !verified {
            return Err("fixture signature did not verify for its own static key".into());
        }
        let other_static = own.key.verify(&other.message, &own.signature);
        let other_identity = other.key.verify(&own.message, &own.signature);
        emit(&own.key.to_peer_id().to_bytes())?;
        emit(&[verified, other_static, other_identity].map(u8::from))?;
    }
    Ok(())
}

fn participant(initiator: bool, identity: &Keypair) -> Result<(HandshakeState, Vec<u8>)> {
    let secret = read_key()?;
    let ephemeral = read_key()?;
    let extensions = match read_record()?.as_slice() {
        [0] => None,
        [1, bytes @ ..] => Some(bytes.to_vec()),
        _ => return Err("expected extension presence flag 0 or 1".into()),
    };
    let public = x25519(secret, X25519_BASEPOINT_BYTES);
    let payload = Payload {
        identity_key: identity.public().encode_protobuf(),
        identity_sig: identity.sign(&signed_message(&public))?,
        extensions,
    };
    Ok((
        start(initiator, &secret, &ephemeral, &[])?,
        payload.encode_to_vec(),
    ))
}

fn authenticate(reader: &HandshakeState, bytes: &[u8], expected: PeerId) -> Result<PeerId> {
    let payload = Payload::decode(bytes)?;
    let key = PublicKey::try_decode_protobuf(&payload.identity_key)?;
    let remote = reader.get_remote_static().ok_or("missing remote static")?;
    if !key.verify(&signed_message(remote), &payload.identity_sig) {
        return Err("invalid static key signature".into());
    }
    let id = key.to_peer_id();
    if id != expected {
        return Err(format!("expected {expected}, authenticated {id}").into());
    }
    Ok(id)
}

fn message(
    index: usize,
    writer: &mut HandshakeState,
    reader: &mut HandshakeState,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let received = exchange(
        index,
        payload,
        |p, c| writer.write_message(p, c),
        |c, p| reader.read_message(c, p),
    )?;
    emit(writer.get_handshake_hash())?;
    emit(reader.get_handshake_hash())?;
    Ok(received)
}

pub fn run() -> Result<()> {
    let a = fixture_identity(1)?;
    let b = fixture_identity(2)?;
    let (mut initiator, init_payload) = participant(true, &a)?;
    let (mut responder, resp_payload) = participant(false, &b)?;

    message(1, &mut initiator, &mut responder, &[])?;
    let second = message(2, &mut responder, &mut initiator, &resp_payload)?;
    let resp_id = authenticate(&initiator, &second, b.public().to_peer_id())?;
    let third = message(3, &mut initiator, &mut responder, &init_payload)?;
    let init_id = authenticate(&responder, &third, a.public().to_peer_id())?;
    emit(&second)?;
    emit(&resp_id.to_bytes())?;
    emit(&third)?;
    emit(&init_id.to_bytes())?;
    transport(responder, initiator)
}
