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

fn hex(hash: [u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn handshake(initiator: bool, identity: &[u8; 32]) -> io::Result<(Handshake, PeerId, Vec<String>)> {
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
    let mut hashes = Vec::new();
    if initiator {
        state.start(&mut output).map_err(noise_error)?;
        hashes.push(hex(state.handshake_hash()));
        send(&output)?;
    }
    while !state.is_complete() {
        let frame = read_frame()?;
        output.clear();
        let step = state.receive(&frame, &mut output).map_err(noise_error)?;
        if step.consumed != frame.len() {
            return Err(io::Error::other("incomplete handshake frame"));
        }
        if !output.is_empty() {
            hashes.push(hex(state.before_reply));
        }
        hashes.push(hex(state.handshake_hash()));
        send(&output)?;
    }
    Ok((state, local, hashes))
}

fn seal_and_send(transport: &mut Transport, data: &[u8]) -> io::Result<()> {
    let mut frame = Vec::new();
    transport.seal(data, &mut frame).map_err(noise_error)?;
    send(&frame)
}

fn exchange(
    mut transport: Transport,
    control: bool,
    rounds: impl Iterator<Item = Vec<u8>>,
) -> io::Result<()> {
    for expected in rounds {
        if control {
            seal_and_send(&mut transport, &expected)?;
        }
        let mut plaintext = Vec::new();
        while plaintext.len() < expected.len() {
            let frame = read_frame()?;
            let before = plaintext.len();
            let consumed = transport
                .open(&frame, &mut plaintext)
                .map_err(noise_error)?;
            if consumed != frame.len() || plaintext.len() == before {
                return Err(io::Error::other("unexpected transport frame"));
            }
        }
        if plaintext != expected {
            return Err(io::Error::other("unexpected plaintext"));
        }
        if !control {
            seal_and_send(&mut transport, &plaintext)?;
        }
    }
    Ok(())
}

fn messages(args: &[String]) -> io::Result<impl Iterator<Item = Vec<u8>>> {
    let mut defaults = Vec::new();
    if args.is_empty() {
        defaults = vec![
            b"ethlib".to_vec(),
            (0..=255).collect(),
            b"noise-xx".repeat(512),
        ];
    }
    let mut sizes = Vec::new();
    for arg in args {
        let n: usize = arg.parse().map_err(io::Error::other)?;
        if !arg.bytes().all(|c| c.is_ascii_digit()) || !(1..=131039).contains(&n) {
            return Err(io::Error::other("invalid transport size"));
        }
        sizes.push(n);
    }
    Ok(defaults.into_iter().chain(
        sizes
            .into_iter()
            .map(|n| (0..n).map(|i| ((i + n) % 251) as u8).collect()),
    ))
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [role, id, options @ ..] = args.as_slice() else {
        return Err(io::Error::other("expected role and peer ID"));
    };
    let initiator = match role.as_str() {
        "initiator" => true,
        "responder" => false,
        _ => return Err(io::Error::other("invalid role")),
    };
    let control = initiator && options == ["--control"];
    let sizes = match options {
        [] => &[][..],
        [_] if control => &[],
        [flag, sizes @ ..] if flag == "--transport" && !sizes.is_empty() => sizes,
        _ => {
            return Err(io::Error::other(
                "expected --control or --transport SIZE...",
            ));
        }
    };
    let rounds = messages(sizes)?;
    let expected = PeerId::from_base58(id.as_bytes())
        .map_err(|_| io::Error::other("invalid expected peer ID"))?;
    let mut identity = [0; 32];
    identity[31] = if control { 1 } else { 2 };
    let (state, local, hashes) = handshake(initiator, &identity)?;
    let remote_static = state
        .remote_static()
        .ok_or_else(|| io::Error::other("missing remote static"))?;
    let remote = noise::verify_identity_payload(state.remote_payload(), &remote_static)
        .map_err(noise_error)?;
    if remote != expected {
        return Err(io::Error::other("peer ID mismatch"));
    }
    let hash = hex(state.handshake_hash());
    exchange(
        state.into_transport().map_err(noise_error)?,
        control,
        rounds,
    )?;
    eprintln!(
        r#"{{"local_peer":"{}","remote_peer":"{}","handshake_hash":"{hash}","handshake_hashes":{hashes:?}}}"#,
        base58(local)?,
        base58(remote)?
    );
    Ok(())
}
