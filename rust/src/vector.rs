//! Deterministic Noise XX vectors. No live stream uses these fixture keys.
pub mod auth;

use snow::{
    Builder, HandshakeState,
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, RingResolver},
    types::{Cipher, Dh, Hash, Random},
};
use std::io::{self, Read, Write};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// libp2p-noise keeps its resolver private. Use the same native ring and
// x25519-dalek providers without enabling extra features on snow.
struct VectorResolver;

impl CryptoResolver for VectorResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        RingResolver.resolve_rng()
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        RingResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        RingResolver.resolve_cipher(choice)
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::new(VectorKey::default())),
            _ => None,
        }
    }
}

#[derive(Default)]
struct VectorKey {
    secret: [u8; 32],
    public: [u8; 32],
}

impl Dh for VectorKey {
    fn name(&self) -> &'static str {
        "25519"
    }
    fn pub_len(&self) -> usize {
        self.public.len()
    }
    fn priv_len(&self) -> usize {
        self.secret.len()
    }
    fn privkey(&self) -> &[u8] {
        &self.secret
    }
    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn set(&mut self, secret: &[u8]) {
        self.secret.copy_from_slice(secret);
        self.public = x25519(self.secret, X25519_BASEPOINT_BYTES);
    }

    fn generate(&mut self, _: &mut dyn Random) -> std::result::Result<(), snow::Error> {
        // A missing fixture key must never silently become a random key.
        Err(snow::Error::Rng)
    }

    fn dh(&self, peer: &[u8], out: &mut [u8]) -> std::result::Result<(), snow::Error> {
        let mut point = [0; 32];
        point.copy_from_slice(&peer[..32]);
        out[..32].copy_from_slice(&x25519(self.secret, point));
        Ok(())
    }
}

fn read_record() -> io::Result<Vec<u8>> {
    let mut header = [0; 2];
    io::stdin().read_exact(&mut header)?;
    let mut bytes = vec![0; usize::from(u16::from_be_bytes(header))];
    io::stdin().read_exact(&mut bytes)?;
    Ok(bytes)
}

fn emit(bytes: &[u8]) -> Result<()> {
    io::stdout().write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    io::stdout().write_all(bytes)?;
    Ok(())
}

fn read_key() -> Result<[u8; 32]> {
    read_record()?
        .try_into()
        .map_err(|_| "expected a 32-byte vector key".into())
}

fn start(
    initiator: bool,
    secret: &[u8; 32],
    ephemeral: &[u8; 32],
    prologue: &[u8],
) -> Result<HandshakeState> {
    let suite = "Noise_XX_25519_ChaChaPoly_SHA256".parse()?;
    let builder = Builder::with_resolver(suite, Box::new(VectorResolver))
        .local_private_key(secret)?
        .fixed_ephemeral_key_for_testing_only(ephemeral)
        .prologue(prologue)?;
    Ok(if initiator {
        builder.build_initiator()?
    } else {
        builder.build_responder()?
    })
}

fn exchange(
    index: usize,
    plaintext: &[u8],
    write: impl FnOnce(&[u8], &mut [u8]) -> std::result::Result<usize, snow::Error>,
    read: impl FnOnce(&[u8], &mut [u8]) -> std::result::Result<usize, snow::Error>,
) -> Result<Vec<u8>> {
    let mut wire = vec![0; u16::MAX as usize];
    let len = write(plaintext, &mut wire)?;
    let mut recovered = vec![0; len];
    let n = read(&wire[..len], &mut recovered)?;
    if &recovered[..n] != plaintext {
        return Err(format!("vector payload {index} differs").into());
    }
    emit(&wire[..len])?;
    recovered.truncate(n);
    Ok(recovered)
}

pub fn run() -> Result<()> {
    let mut tx = start(true, &read_key()?, &read_key()?, &read_record()?)?;
    let mut rx = start(false, &read_key()?, &read_key()?, &read_record()?)?;
    for index in 1..=3 {
        exchange(
            index,
            &read_record()?,
            |p, c| tx.write_message(p, c),
            |c, p| rx.read_message(c, p),
        )?;
        std::mem::swap(&mut tx, &mut rx);
    }

    // The responder sends the first transport record.
    emit(tx.get_handshake_hash())?;
    emit(rx.get_handshake_hash())?;
    transport(tx, rx)
}

fn transport(tx: HandshakeState, rx: HandshakeState) -> Result<()> {
    let mut tx = tx.into_transport_mode()?;
    let mut rx = rx.into_transport_mode()?;
    for index in 4..=6 {
        exchange(
            index,
            &read_record()?,
            |p, c| tx.write_message(p, c),
            |c, p| rx.read_message(c, p),
        )?;
        std::mem::swap(&mut tx, &mut rx);
    }
    Ok(())
}
