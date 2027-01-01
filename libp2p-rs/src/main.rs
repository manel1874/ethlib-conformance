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

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [role, id, options @ ..] = args.as_slice() else {
        return Err("expected role and peer ID".into());
    };
    let initiator = match role.as_str() {
        "initiator" => true,
        "responder" => false,
        _ => return Err("invalid role".into()),
    };
    let control = initiator && options == ["--control"];
    let sizes = match options {
        [] => &[][..],
        [_] if control => &[],
        [flag, sizes @ ..] if flag == "--transport" && !sizes.is_empty() => sizes,
        _ => return Err("expected --control or --transport SIZE...".into()),
    };
    let rounds = messages(sizes)?;
    block_on(run(initiator, id.parse()?, control, rounds))
}

async fn run(
    initiator: bool,
    expected: PeerId,
    control: bool,
    rounds: impl Iterator<Item = Vec<u8>>,
) -> Result<(), Box<dyn Error>> {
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
    for (i, plaintext) in rounds.enumerate() {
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

    let hex = |digest: &[u8]| {
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let hash = hex(stream.handshake_hash());
    let hashes: Vec<_> = stream.handshake_hashes().iter().map(|h| hex(h)).collect();
    eprintln!(
        r#"{{"local_peer":"{local}","remote_peer":"{remote}","handshake_hash":"{hash}","handshake_hashes":{hashes:?}}}"#
    );
    Ok(())
}
