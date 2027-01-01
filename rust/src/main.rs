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

fn fixture_identity(scalar: u8) -> Result<Keypair, Box<dyn Error>> {
    let mut secret = [0u8; 32];
    secret[31] = scalar;
    let key = secp256k1::SecretKey::try_from_bytes(secret)?;
    Ok(Keypair::from(secp256k1::Keypair::from(key)))
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().collect();
    let (role, expected, sizes) =
        match &args[..] {
            [_, mode] if mode == "vector" => return vector::run(),
            [_, mode] if mode == "auth-vector" => return vector::auth::run(),
            [_, mode] if mode == "identity-checks" => return vector::auth::identity_checks(),
            [_, role, expected] => (role, expected, &args[3..]),
            [_, role, expected, flag, sizes @ ..] if flag == "--transport" && !sizes.is_empty() => (role, expected, sizes),
            _ => return Err(
                "usage: rust-peer vector | auth-vector | identity-checks | <initiator|responder> <remote-peer-id> [--transport SIZE ...]"
                    .into(),
            ),
        };
    let expected: PeerId = expected.parse()?;

    // Only the test identity is fixed. Config creates fresh Noise keys.
    let identity = fixture_identity(2)?;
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

    let mut rounds = vec![
        b"ethlib".to_vec(),
        (0..=255).collect(),
        b"noise-xx".repeat(512),
    ];
    if !sizes.is_empty() {
        rounds.clear();
        for arg in sizes {
            let n: usize = arg.parse()?;
            if !(1..=131039).contains(&n) {
                return Err("invalid transport size".into());
            }
            rounds.push((0..n).map(|i| ((i + n) % 251) as u8).collect());
        }
    }
    for (i, plaintext) in rounds.into_iter().enumerate() {
        let mut received = vec![0; plaintext.len()];
        block_on(stream.read_exact(&mut received))?;
        if received != plaintext {
            return Err(format!("plaintext differs in round {}", i + 1).into());
        }
        block_on(stream.write_all(&received))?;
        block_on(stream.flush())?;
    }

    report(local, remote)
}

// build.py enables this cfg only when the temporary libp2p-noise copy is active.
#[allow(unexpected_cfgs)]
fn report(local: PeerId, remote: PeerId) -> Result<(), Box<dyn Error>> {
    #[cfg(ethlib_observer)]
    let extra = {
        let hashes: Vec<String> = libp2p_noise::HANDSHAKE_HASHES
            .lock()
            .unwrap()
            .iter()
            .map(|h| h.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        let [first, second, last] = hashes.as_slice() else {
            return Err("expected three live Noise handshake hashes".into());
        };
        format!(r#","handshake_hashes":["{first}","{second}","{last}"],"handshake_hash":"{last}""#)
    };
    #[cfg(not(ethlib_observer))]
    let extra = "";
    eprintln!(r#"{{"local_peer":"{local}","remote_peer":"{remote}"{extra}}}"#);
    Ok(())
}
