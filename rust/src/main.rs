mod vector;

use futures::{AsyncReadExt, AsyncWriteExt, executor::block_on, io::AllowStdIo};
use libp2p_core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p_identity::{Keypair, PeerId, secp256k1};
use libp2p_noise::Config;
use std::{env, error::Error, io};

// The subprocess has a single task. Reserve both pipes for the Noise byte stream.
struct Pipes;

impl io::Read for Pipes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut io::stdin(), buf)
    }
}

impl io::Write for Pipes {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut io::stdout(), buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut io::stdout())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().collect();
    if matches!(&args[..], [_, mode] if mode == "vector") {
        return vector::run();
    }
    let [_, role, expected] = &args[..] else {
        return Err("usage: rust-peer vector | <initiator|responder> <remote-peer-id>".into());
    };
    let expected: PeerId = expected.parse()?;

    // Only the test identity is fixed. Config creates fresh Noise keys.
    let mut secret = [0u8; 32];
    secret[31] = 2;
    let key = secp256k1::SecretKey::try_from_bytes(secret)?;
    let identity = Keypair::from(secp256k1::Keypair::from(key));
    let local = identity.public().to_peer_id();
    let config = Config::new(&identity)?;
    let wire = AllowStdIo::new(Pipes);
    let handshake = match role.as_str() {
        "initiator" => config.upgrade_outbound(wire, "/noise"),
        "responder" => config.upgrade_inbound(wire, "/noise"),
        _ => return Err("expected initiator or responder".into()),
    };
    let (remote, mut stream) = block_on(handshake)?;
    if remote != expected {
        return Err(format!("expected peer {expected}, authenticated {remote}").into());
    }

    let rounds = [
        b"ethlib".to_vec(),
        (0..=255).collect(),
        b"noise-xx".repeat(512),
    ];
    for (i, plaintext) in rounds.into_iter().enumerate() {
        let mut received = vec![0; plaintext.len()];
        block_on(stream.read_exact(&mut received))?;
        if received != plaintext {
            return Err(format!("plaintext differs in round {}", i + 1).into());
        }
        block_on(stream.write_all(&received))?;
        block_on(stream.flush())?;
    }

    eprintln!(r#"{{"local_peer":"{local}","remote_peer":"{remote}"}}"#);
    Ok(())
}
