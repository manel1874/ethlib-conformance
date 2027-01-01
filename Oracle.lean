import UnknownFields
import Streaming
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

-- Fixed secp256k1 identities are public test data. Ephemeral keys are fresh in live sessions.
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

private def checkedCompletion (s : Libp2pState) (expected : ByteArray) :
    IO (Conformance.Observation × Conformance.Channel) := do
  let ch ← checkResult "authenticated transport" (Conformance.authenticatedTransport s expected)
  let observation := Conformance.observe s ch.staticKey ch.publicKey ch.peerId ch.signature
  unless observation = Conformance.passed do
    throw (IO.userError s!"completion observation failed: {(Lean.toJson observation).compress}")
  unless ch.tx.key.isSome && ch.rx.key.isSome && ch.tx.nonce == 0 && ch.rx.nonce == 0 do
    throw (IO.userError "unexpected initial cipher state")
  return (observation, ch)

private def roundBytes (n : Nat) : ByteArray := Id.run do
  let mut out := ByteArray.emptyWithCapacity n
  for i in [:n] do out := out.push (UInt8.ofNat ((n + i) % 251))
  return out

-- Check the variant against the proved family and the signed fixture before
-- sending those exact bytes. Keep the completion check from writeLibp2p.
private def writeVariant (s : Libp2pState) (original variant : ByteArray)
    (allowed : Payload → List ByteArray) : IO (Libp2pState × ByteArray) := do
  let staticPub := EthLib.Cryptography.X25519.publicKey s.handshake.staticKey
  let decoded ← checkResult "variant payload" (decodePayload variant)
  unless (allowed decoded).contains variant do
    throw (IO.userError "outside the proved payload variants")
  let canonical ← checkResult "encode payload" (encodePayload decoded)
  let signed ← checkResult "make payload" (makePayload (identity 1) staticPub decoded.extensions)
  unless canonical == original && signed == original do
    throw (IO.userError "known fields differ from the signed fixture")
  let auth ← checkResult "authenticate payload variant" (authenticatePayload staticPub variant)
  unless (remoteInfo auth).2.1 == (← peer 1) do
    throw (IO.userError "unexpected fixture identity")
  let (handshake, message) ← checkResult "write payload variant" (writeMessage s.handshake variant)
  let next := { s with handshake := handshake }
  if handshake.step == 3 then
    let _ ← checkResult "variant completion" (complete next)
  return (next, message)

private def exchange (initiator : Bool) (fixture : Bool := false)
    (sizes : List Nat := []) (frameLimit : Nat := 65519)
    (allowed : Option (Payload → List ByteArray) := none) : IO Unit := do
  -- The runner supplies local fixture records before it relays any peer frames.
  let localKey ← if fixture then checkResult "fixture static" (readKey (← recv)) else fresh
  let expected ← if fixture then some <$> recv else pure none
  let variant ← if allowed.isSome then some <$> recv else pure none
  let mut s := initializeLibp2p initiator localKey (← fresh)
  let mut hashes := #[]
  for n in [1:4] do
    if initiator == (n != 2) then
      let payload := if n == 1 then none else expected
      let ext ← match payload with
        | some bytes => do pure (← checkResult "fixture payload" (decodePayload bytes)).extensions
        | none => pure none
      let (next, msg) ← match payload, variant, allowed with
        | some bytes, some alternative, some family => writeVariant s bytes alternative family
        | _, _, _ => do
          let result ← checkResult s!"write {n}" (writeLibp2p s (identity 1) ext)
          if let some bytes := payload then
            let (_, wanted) ← checkResult "fixture write" (writeMessage s.handshake bytes)
            unless result.2 == wanted do throw (IO.userError "signed fixture payload differs")
          pure result
      send msg
      s := next
    else
      let msg ← recv
      let result := readLibp2p s msg
      if let .error .identity := result then explainIdentity s.handshake msg n
      s ← checkResult s!"read {n}" result
    hashes := hashes.push (s.handshake.symmetric.hash.toArray.map UInt8.toNat)
  let (observation, ch) ← checkedCompletion s (← peer 2)
  let mut tx := ch.tx
  let mut rx := ch.rx
  let mut sent := #[]
  let mut received := #[]
  let octets : ByteArray := ⟨(Array.range 256).map Nat.toUInt8⟩
  let large := (String.join (List.replicate 512 "noise-xx")).toUTF8
  let rounds := if sizes.isEmpty then ["ethlib".toUTF8, octets, large] else sizes.map roundBytes
  for plain in rounds do
    for index in [:(plain.size + frameLimit - 1) / frameLimit] do
      let offset := index * frameLimit
      let part := plain.extract offset (min plain.size (offset + frameLimit))
      let (next, msg) ← checkResult "encrypt" (encryptWithAd tx .empty part)
      unless next.nonce == tx.nonce + 1 && msg.size == part.size + 16 do
        throw (IO.userError "unexpected send nonce or length")
      tx := next
      send msg
    let mut echoed := ByteArray.empty
    while echoed.size < plain.size do
      let msg ← recv
      let (next, part) ← checkResult "decrypt" (decryptWithAd rx .empty msg)
      unless next.nonce == rx.nonce + 1 && msg.size == part.size + 16 do
        throw (IO.userError "unexpected receive nonce or length")
      rx := next
      echoed := echoed ++ part
    unless echoed == plain do throw (IO.userError s!"echo differs for {plain.size} bytes")
    sent := sent.push tx.nonce.toNat
    received := received.push rx.nonce.toNat
  let variantDigest := variant.map fun bytes =>
    (EthLib.Cryptography.Hash.Sha256.hash32 bytes).toArray.map UInt8.toNat
  let report := Lean.Json.mkObj [
    ("variant_payload_digest", Lean.toJson variantDigest),
    ("send_nonces", Lean.toJson sent),
    ("receive_nonces", Lean.toJson received),
    ("authentication", Lean.toJson observation),
    ("remote_peer", Lean.toJson (ch.peerId.data.map UInt8.toNat)),
    ("handshake_hashes", Lean.toJson hashes),
    ("handshake_hash", Lean.toJson (s.handshake.symmetric.hash.toArray.map UInt8.toNat)),
    ("signature_bytes", Lean.toJson ch.signature.size),
    ("extension_bytes", Lean.toJson (ch.extensions.map ByteArray.size))]
  IO.eprintln report.compress

-- The runner passes the published test inputs in length-prefixed records.
private def startVector (initiator : Bool) : IO HandshakeState := do
  let localKey ← checkResult "static" (readKey (← recv))
  let ephemeral ← checkResult "ephemeral" (readKey (← recv))
  return initializeHandshake initiator localKey ephemeral (← recv)

private def vectorTransport (rTx rRx iTx iRx : CipherState) : IO Unit := do
  unless rTx.key == iRx.key && rRx.key == iTx.key do
    throw (IO.userError "transport directions disagree")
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
  vectorTransport rTx rRx iTx iRx

-- The leading byte distinguishes an omitted extension from a present empty one.
private def startAuthenticated (initiator : Bool) : IO (Libp2pState × Option ByteArray) := do
  let staticKey ← checkResult "static" (readKey (← recv))
  let ephemeral ← checkResult "ephemeral" (readKey (← recv))
  let field ← recv
  let extensions ← match field.data.toList with
    | [0] => pure none
    | 1 :: bytes => pure (some (ByteArray.mk bytes.toArray))
    | _ => throw (IO.userError "invalid vector extension marker")
  return (initializeLibp2p initiator staticKey ephemeral, extensions)

-- Emit the bytes recovered from the saved message, including the original protobuf encoding.
private def reportIdentity (s : Libp2pState) (expected : UInt8)
    (extensions : Option ByteArray) : IO Conformance.Channel := do
  let (_, ch) ← checkedCompletion s (← peer expected)
  unless (Conformance.authenticatedTransport s (← peer 3) matches .error .identity) do
    throw (IO.userError "expected rejection of a different peer ID")
  unless ch.extensions == extensions do throw (IO.userError "vector extensions differ")
  let some (before, msg) := s.remoteMessage | throw (IO.userError "missing peer message")
  let (_, payload) ← checkResult "read identity" (readMessage before msg)
  send payload
  send ch.peerId
  return ch

private def authenticatedVector : IO Unit := do
  let (init, initExt) ← startAuthenticated true
  let (resp, respExt) ← startAuthenticated false
  let mut writer := init
  let mut reader := resp
  for n in [1:4] do
    -- Both endpoints must still report the phase error after zero, one or two messages.
    for endpoint in [writer, reader] do
      unless endpoint.handshake.step = n - 1 do throw (IO.userError "wrong vector step")
      unless (complete endpoint matches .error .wrongPhase) &&
          (Conformance.authenticatedTransport endpoint .empty matches .error .wrongPhase) do
        throw (IO.userError s!"expected wrongPhase before message {n}")
    let key := identity (if n == 2 then 2 else 1)
    let ext := if n == 1 then none else if n == 2 then respExt else initExt
    let (written, msg) ← checkResult s!"write {n}" (writeLibp2p writer key ext)
    let read ← checkResult s!"read {n}" (readLibp2p reader msg)
    send msg
    send (packBytes written.handshake.symmetric.hash)
    send (packBytes read.handshake.symmetric.hash)
    writer := read
    reader := written
  -- The initiator received message 2 and the responder received message 3.
  let i ← reportIdentity reader 2 respExt
  let r ← reportIdentity writer 1 initExt
  vectorTransport r.tx r.rx i.tx i.rx

-- Public vector inputs only. Each association is checked offline, outside a handshake.
private structure FixtureIdentity where
  key : Key
  payload : Payload
  encoded : ByteArray

private def fixtureIdentity : IO FixtureIdentity := do
  let secret ← checkResult "fixture key" (readKey (← recv))
  let bytes ← recv
  let p ← checkResult "fixture payload" (decodePayload bytes)
  let _ ← checkResult "fixture identity" (Libp2p.decodePublicKey p.publicKey)
  let _ ← checkResult "fixture signature" (Libp2p.decodeSignature p.signature)
  return ⟨EthLib.Cryptography.X25519.publicKey secret, p, bytes⟩

private def identityChecks (own other : FixtureIdentity) : IO Unit := do
  -- Keep the payload intact and ask the Lean authenticator about both public keys.
  let _ ← checkResult "fixture authentication" (authenticatePayload own.key own.encoded)
  unless (authenticatePayload other.key own.encoded matches .error .identity) do
    throw (IO.userError "expected identity error for the other static key")
  let verifies := fun identity key =>
    if Libp2p.verify identity (signedStatic key) own.payload.signature then (1 : UInt8) else 0
  send (Libp2p.peerId own.payload.publicKey)
  send ⟨#[verifies own.payload.publicKey own.key, verifies own.payload.publicKey other.key,
      verifies other.payload.publicKey own.key]⟩

-- These checks exercise the reference locally. No oversized frame is sent to a peer.
private def frameChecks : IO Unit := do
  for n in [0, 1, 255, 256, 32767, 32768, 65535] do
    let body := roundBytes n
    let wire ← checkResult "frame" (frame body)
    unless wire.size == n + 2 && wire[0]! == (n / 256).toUInt8 && wire[1]! == n.toUInt8 do
      throw (IO.userError s!"incorrect length prefix for {n} bytes")
    unless (← checkResult "unframe" (unframe wire)) == body do
      throw (IO.userError s!"incorrect frame round trip for {n} bytes")
  unless (frame (roundBytes 65536) matches .error .messageTooLong) do
    throw (IO.userError "expected messageTooLong for a 65536-byte body")
  let state := initializeKey (some (identity 1))
  unless (encryptWithAd state .empty (roundBytes 65520) matches .error .messageTooLong) do
    throw (IO.userError "expected messageTooLong for 65520 plaintext bytes")

-- Local fixture protocol. An empty control record ends each list of nonempty
-- chunks. Each direction has its own decoder and its own end-of-stream check.
private def checkStreams : IO Unit := do
  for _ in [:2] do
    let mut chunks := #[]
    repeat
      let chunk ← recv
      if chunk.isEmpty then break
      chunks := chunks.push chunk
    let some bodies := Conformance.decodeStream chunks.toList
      | throw (IO.userError "partial Noise frame at end of stream")
    send ⟨(natToBytes 4 bodies.length).toArray⟩
    for body in bodies do send body

def main : List String → IO Unit
  | ["stream-check"] => checkStreams
  | ["frame-checks"] => frameChecks
  | ["vector"] => vector
  | ["auth-vector"] => authenticatedVector
  | ["identity-checks"] => do
    let a ← fixtureIdentity
    let b ← fixtureIdentity
    identityChecks a b
    identityChecks b a
  | ["ids"] => do send (← peer 1); send (← peer 2)
  | ["alternate-id"] => do send (← peer 3)
  | role :: "--transport" :: first :: rest => do
    unless role == "initiator" || role == "responder" do throw (IO.userError "invalid role")
    let (limit, args) ← if first == "--frame-limit" then do
        let value :: head :: tail := rest | throw (IO.userError "expected frame limit and sizes")
        let some limit := value.toNat? | throw (IO.userError "invalid frame limit")
        unless 1 ≤ limit && limit ≤ 65519 do throw (IO.userError "invalid frame limit")
        pure (limit, head :: tail)
      else pure (65519, first :: rest)
    let sizes ← args.mapM fun arg => do
      let some n := arg.toNat? | throw (IO.userError "invalid size")
      unless 1 ≤ n && n ≤ 131039 do throw (IO.userError "transport size outside test range")
      return n
    exchange (role == "initiator") false sizes limit
  | ["initiator"] => exchange true
  | ["responder"] => exchange false
  | ["initiator", "--fixture-payload"] => exchange true true
  | ["responder", "--fixture-payload"] => exchange false true
  | ["initiator", "--ordered-payload"] => exchange true true (allowed := some Conformance.payloadOrders)
  | ["responder", "--ordered-payload"] => exchange false true (allowed := some Conformance.payloadOrders)
  | ["initiator", "--unknown-payload"] => exchange true true (allowed := some Conformance.unknownPayloads)
  | ["responder", "--unknown-payload"] => exchange false true (allowed := some Conformance.unknownPayloads)
  | _ => throw (IO.userError "usage: oracle vector|auth-vector|identity-checks|frame-checks|stream-check|ids|alternate-id|initiator|responder [--fixture-payload | --ordered-payload | --unknown-payload | --transport [--frame-limit N] SIZE ...]")
