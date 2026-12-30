use keyops::{KeyOps, Native};
use multiaddr::PeerId;
use noise::{Handshake, Transport};
use std::fs::File;
use std::io::{self, Read, Write};

fn noise_error(err: noise::Error) -> io::Error {
    io::Error::other(format!("Sidewinder Noise: {err:?}"))
}

fn base58(id: PeerId) -> io::Result<String> {
    let mut bytes = Vec::new();
    id.to_base58(&mut bytes);
    String::from_utf8(bytes).map_err(io::Error::other)
}

// Sidewinder expects a complete frame, including its length prefix.
fn read_frame() -> io::Result<Vec<u8>> {
    let mut input = io::stdin().lock();
    let mut header = [0; noise::LENGTH_PREFIX_BYTES];
    input.read_exact(&mut header)?;
    let len = usize::from(u16::from_be_bytes(header));
    let mut frame = header.to_vec();
    frame.resize(header.len() + len, 0);
    input.read_exact(&mut frame[header.len()..])?;
    Ok(frame)
}

fn send(frame: &[u8]) -> io::Result<()> {
    let mut output = io::stdout().lock();
    output.write_all(frame)?;
    output.flush()
}

fn handshake(initiator: bool, identity: &[u8; 32]) -> io::Result<(Handshake, PeerId)> {
    let mut rng = File::open("/dev/urandom")?;
    let mut static_key = [0; 32];
    let mut ephemeral = [0; 32];
    rng.read_exact(&mut static_key)?;
    rng.read_exact(&mut ephemeral)?;
    let public = Native::x25519_public(&static_key);
    let mut payload = Vec::new();
    noise::encode_identity_payload(identity, &public, &mut payload).map_err(noise_error)?;
    let key = noise::decode_handshake_payload(&payload)
        .map_err(noise_error)?
        .identity_key;
    let local = PeerId::from_public_key_protobuf(key.of(&payload));

    let mut state = if initiator {
        Handshake::initiator(&static_key, &ephemeral, &payload)
    } else {
        Handshake::responder(&static_key, &ephemeral, &payload)
    }
    .map_err(noise_error)?;
    let mut output = Vec::new();
    if initiator {
        state.start(&mut output).map_err(noise_error)?;
        send(&output)?;
    }
    while !state.is_complete() {
        let frame = read_frame()?;
        output.clear();
        let step = state.receive(&frame, &mut output).map_err(noise_error)?;
        if step.consumed != frame.len() {
            return Err(io::Error::other("incomplete handshake frame"));
        }
        send(&output)?;
    }
    Ok((state, local))
}

fn seal_and_send(transport: &mut Transport, data: &[u8]) -> io::Result<()> {
    let mut frame = Vec::new();
    transport.seal(data, &mut frame).map_err(noise_error)?;
    send(&frame)
}

fn exchange(mut transport: Transport, control: bool) -> io::Result<()> {
    for expected in [
        b"ethlib".to_vec(),
        (0..=255).collect(),
        b"noise-xx".repeat(512),
    ] {
        if control {
            seal_and_send(&mut transport, &expected)?;
        }
        let frame = read_frame()?;
        let mut plaintext = Vec::new();
        let consumed = transport
            .open(&frame, &mut plaintext)
            .map_err(noise_error)?;
        if consumed != frame.len() || plaintext != expected {
            return Err(io::Error::other("unexpected transport frame or plaintext"));
        }
        if !control {
            seal_and_send(&mut transport, &plaintext)?;
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (initiator, expected, control) = match args.as_slice() {
        [role, id] if role == "initiator" => (true, id, false),
        [role, id] if role == "responder" => (false, id, false),
        [role, id, flag] if role == "initiator" && flag == "--control" => (true, id, true),
        _ => {
            return Err(io::Error::other(
                "expected role, peer ID and optional --control",
            ));
        }
    };
    let expected = PeerId::from_base58(expected.as_bytes())
        .map_err(|_| io::Error::other("invalid expected peer ID"))?;
    let mut identity = [0; 32];
    identity[31] = if control { 1 } else { 2 };
    let (state, local) = handshake(initiator, &identity)?;
    let remote_static = state
        .remote_static()
        .ok_or_else(|| io::Error::other("missing remote static"))?;
    let remote = noise::verify_identity_payload(state.remote_payload(), &remote_static)
        .map_err(noise_error)?;
    if remote != expected {
        return Err(io::Error::other("peer ID mismatch"));
    }
    let hash: String = state
        .handshake_hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    exchange(state.into_transport().map_err(noise_error)?, control)?;
    eprintln!(
        r#"{{"local_peer":"{}","remote_peer":"{}","handshake_hash":"{hash}"}}"#,
        base58(local)?,
        base58(remote)?
    );
    Ok(())
}
