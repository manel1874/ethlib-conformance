use futures::{executor::block_on, io::AllowStdIo, AsyncReadExt, AsyncWriteExt};
use libp2prs_core::{
    identity::{secp256k1, Keypair},
    upgrade::UpgradeInfo,
    PeerId,
};
use libp2prs_noise::{Keypair as NoiseKeypair, NoiseConfig, RemoteIdentity, X25519Spec};
use std::{env, error::Error, io};

// The process runs one handshake. Reserve stdin and stdout for Noise frames.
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
    let args: Vec<_> = env::args().skip(1).collect();
    let (initiator, expected, control) = match &args[..] {
        [role, peer] if role == "initiator" => (true, peer, false),
        [role, peer] if role == "responder" => (false, peer, false),
        [role, peer, flag] if role == "initiator" && flag == "--control" => (true, peer, true),
        _ => {
            return Err(
                "usage: libp2p-rs-peer initiator <peer> [--control] | responder <peer>".into(),
            )
        }
    };
    block_on(run(initiator, expected.parse()?, control))
}

async fn run(initiator: bool, expected: PeerId, control: bool) -> Result<(), Box<dyn Error>> {
    let mut secret = [0u8; 32];
    secret[31] = if control { 1 } else { 2 };
    let key = secp256k1::SecretKey::from_bytes(secret)?;
    let identity = Keypair::Secp256k1(secp256k1::Keypair::from(key));
    let local = identity.public().into_peer_id();

    let dh_keys = NoiseKeypair::<X25519Spec>::new().into_authentic(&identity)?;
    let config = NoiseConfig::xx(dh_keys, identity);
    if !config.protocol_info().contains(&b"/noise".as_slice()) {
        return Err("expected the /noise protocol".into());
    }
    let (remote, mut stream) = config.handshake(AllowStdIo::new(Pipes), initiator).await?;
    let RemoteIdentity::IdentityKey(remote) = remote else {
        return Err("missing authenticated identity key".into());
    };
    let remote = remote.into_peer_id();
    if remote != expected {
        return Err(format!("expected peer {expected}, authenticated {remote}").into());
    }

    // EthLib sends first in both roles. Its place in the control is the initiator.
    let rounds = [
        b"ethlib".to_vec(),
        (0..=255).collect(),
        b"noise-xx".repeat(512),
    ];
    for (i, plaintext) in rounds.into_iter().enumerate() {
        if control {
            stream.write_all(&plaintext).await?;
            stream.flush().await?;
        }
        let mut received = vec![0; plaintext.len()];
        stream.read_exact(&mut received).await?;
        if received != plaintext {
            return Err(format!("plaintext differs in round {}", i + 1).into());
        }
        if !control {
            stream.write_all(&received).await?;
            stream.flush().await?;
        }
    }

    let hash: String = stream
        .handshake_hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    eprintln!(r#"{{"local_peer":"{local}","remote_peer":"{remote}","handshake_hash":"{hash}"}}"#);
    Ok(())
}
