import EthLib.Networking.Proofs.Noise
import Lean.Data.Json

open EthLib.Base EthLib.Networking EthLib.Networking.Noise
open EthLib.Cryptography.Secp256k1

private def checkResult {ε α : Type} [Repr ε] (stage : String) : Except ε α → IO α
  | .ok value => pure value
  | .error e => throw (IO.userError s!"{stage}: {repr e}")

private def readExactly (size : Nat) : IO ByteArray := do
  let input ← IO.getStdin
  let mut result := ByteArray.empty
  while result.size < size do
    let chunk ← input.read (size - result.size).toUSize
    if chunk.isEmpty then throw (IO.userError "unexpected EOF in frame")
    result := result ++ chunk
  return result

private def recv : IO ByteArray := do
  let header ← readExactly 2
  let body ← readExactly (bytesToNat header.data.toList)
  checkResult "unframe" (unframe (header ++ body))

private def send (bytes : ByteArray) : IO Unit := do
  let output ← IO.getStdout
  output.write (← checkResult "frame" (frame bytes))
  output.flush

-- Fixed secp256k1 identities are public test data. Noise keys are fresh in each session.
private def identity (scalar : UInt8) : Key :=
  Vector.ofFn fun i => if i.val == 31 then scalar else 0

private def peer (scalar : UInt8) : IO ByteArray := do
  return Libp2p.peerId (← checkResult "public key" (Libp2p.publicKey (identity scalar)))

private def fresh : IO Key := do
  checkResult "random key" (readKey (← IO.getRandomBytes 32))

-- EthLib's identity decoder checks the DER bytes and the low-s rule together.
-- For reporting only, recognize the canonical encoding of two secp256k1 scalars.
private def derScalars (sig : ByteArray) : Option (Nat × Nat) := do
  let 0x30 :: _ :: 0x02 :: len :: rest := sig.data.toList | none
  let 0x02 :: _ :: ss := rest.drop len.toNat | none
  let r := bytesToNat (rest.take len.toNat)
  let s := bytesToNat ss
  guard (0 < r ∧ r < Fn.modulus ∧ 0 < s ∧ s < Fn.modulus)
  guard (Libp2p.encodeSignature r s == sig)
  return (r, s)

-- The diagnostic recognizes both scalar ranges, while the profile requires low s.
#guard derScalars (Libp2p.encodeSignature 1 1) == some (1, 1)
#guard derScalars (Libp2p.encodeSignature 1 (Fn.modulus - 1)) == some (1, Fn.modulus - 1)
#guard derScalars (Libp2p.encodeSignature 1 Fn.modulus) == none
#guard derScalars (Libp2p.encodeSignature 1 1 ++ ⟨#[0]⟩) == none

-- After identity rejection, inspect the public signature separately from the handshake.
-- No state or re-encoded payload is returned to the protocol.
private def explainIdentity (before : HandshakeState) (msg : ByteArray) (n : Nat) : IO Unit := do
  let .ok (received, bytes) := readMessage before msg | return
  let some key := received.remoteStatic | return
  let .ok payload := decodePayload bytes | return
  let sig := payload.signature
  let strict := match Libp2p.decodeSignature sig with
    | .ok _ => true
    | .error _ => false
  let der := derScalars sig
  let verifies := do
    let (r, s) ← der
    let point ← (Libp2p.decodePublicKey payload.publicKey).toOption
    return Ecdsa.verify point (EthLib.Cryptography.Hash.Sha256.hash32 (signedStatic key)) r s
  let compactCheck : Option Bool := if sig.size == 64 && der.isNone then
      let r := bytesToNat (sig.extract 0 32).data.toList
      let s := bytesToNat (sig.extract 32 64).data.toList
      some (Libp2p.verify payload.publicKey (signedStatic key) (Libp2p.encodeSignature r s))
    else none
  let report := Lean.Json.mkObj [
    ("message", Lean.toJson n),
    ("signature_bytes", Lean.toJson sig.size),
    ("expected_identity_key", Lean.toJson (Libp2p.peerId payload.publicKey == (← peer 2))),
    ("strict_der_decoded", Lean.toJson strict),
    ("canonical_der_scalars", Lean.toJson der.isSome),
    ("low_s", Lean.toJson (der.map fun rs => Ecdsa.isLowS rs.2)),
    ("ecdsa_verified", Lean.toJson verifies),
    ("compact_as_der_verified", Lean.toJson compactCheck)]
  IO.eprintln report.compress

private def exchange (initiator : Bool) : IO Unit := do
  let mut s := initializeLibp2p initiator (← fresh) (← fresh)
  for n in [1:4] do
    if initiator == (n != 2) then
      let (next, msg) ← checkResult s!"write {n}" (writeLibp2p s (identity 1) none)
      send msg
      s := next
    else
      let msg ← recv
      let result := readLibp2p s msg
      if let .error .identity := result then explainIdentity s.handshake msg n
      s ← checkResult s!"read {n}" result
  let (_, _, remote, signature, extensions) ← checkResult "completion" (complete s)
  unless remote == (← peer 2) do throw (IO.userError "unexpected authenticated peer")
  let (tx, rx) ← checkResult "transport" (transport s.handshake)
  let mut tx := tx
  let mut rx := rx
  let octets : ByteArray := ⟨(Array.range 256).map Nat.toUInt8⟩
  let large := (String.join (List.replicate 512 "noise-xx")).toUTF8
  for plain in ["ethlib".toUTF8, octets, large] do
    let (next, msg) ← checkResult "encrypt" (encryptWithAd tx .empty plain)
    tx := next
    send msg
    let mut echoed := ByteArray.empty
    while echoed.size < plain.size do
      let (next, part) ← checkResult "decrypt" (decryptWithAd rx .empty (← recv))
      rx := next
      echoed := echoed ++ part
    unless echoed == plain do throw (IO.userError s!"echo differs for {plain.size} bytes")
  let report := Lean.Json.mkObj [
    ("remote_peer", Lean.toJson (remote.data.map UInt8.toNat)),
    ("handshake_hash", Lean.toJson (s.handshake.symmetric.hash.toArray.map UInt8.toNat)),
    ("signature_bytes", Lean.toJson signature.size),
    ("extension_bytes", Lean.toJson (extensions.map ByteArray.size))]
  IO.eprintln report.compress

-- The runner passes the published test inputs in length-prefixed records.
private def startVector (initiator : Bool) : IO HandshakeState := do
  let localKey ← checkResult "static" (readKey (← recv))
  let ephemeral ← checkResult "ephemeral" (readKey (← recv))
  return initializeHandshake initiator localKey ephemeral (← recv)

private def vector : IO Unit := do
  let mut writer ← startVector true
  let mut reader ← startVector false
  for n in [1:4] do
    let plain ← recv
    let (written, msg) ← checkResult s!"write {n}" (writeMessage writer plain)
    let (read, out) ← checkResult s!"read {n}" (readMessage reader msg)
    unless plain == out do throw (IO.userError s!"handshake payload {n} differs")
    send msg
    writer := read
    reader := written
  -- After message three the responder sends the first transport record.
  send (packBytes writer.symmetric.hash)
  send (packBytes reader.symmetric.hash)
  let (rTx, rRx) ← checkResult "responder" (transport writer)
  let (iTx, iRx) ← checkResult "initiator" (transport reader)
  let mut forward := (rTx, iRx)
  let mut backward := (iTx, rRx)
  for n in [1:4] do
    let plain ← recv
    let (tx, msg) ← checkResult "encrypt vector" (encryptWithAd forward.1 .empty plain)
    let (rx, out) ← checkResult "decrypt vector" (decryptWithAd forward.2 .empty msg)
    unless plain == out do throw (IO.userError s!"transport payload {n} differs")
    send msg
    forward := backward
    backward := (tx, rx)

def main : List String → IO Unit
  | ["vector"] => vector
  | ["ids"] => do send (← peer 1); send (← peer 2)
  | ["initiator"] => exchange true
  | ["responder"] => exchange false
  | _ => throw (IO.userError "usage: oracle vector|ids|initiator|responder")
