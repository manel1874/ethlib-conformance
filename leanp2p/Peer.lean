import Libp2p.Security.Noise
import Lean.Data.Json

set_option autoImplicit false

open Libp2p.Identity
open Libp2p.Security.Noise

private def requireOk {ε α : Type} [Repr ε] (stage : String) : Except ε α → IO α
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

private def readFrame : IO (ByteArray × ByteArray) := do
  let header ← readExactly 2
  let (size, _) ← requireOk "header" (Streams.Framing.headerB? .u16be maxMessage header)
  return (header, ← readExactly size)

private def writeFrame (frame : ByteArray) : IO Unit := do
  let output ← IO.getStdout
  output.write frame
  output.flush

-- SecureConn hides the transcript hash. Drive the public handshake core so
-- the runner can compare each hash with EthLib and the wire transcript.
private def handshake (role : Libp2p.Core.Role) (identity : PrivKey) (expected : String) :
    IO (Completion × PeerId × String × Array String) := do
  let cfg ← requireOk "static key" (← (Config.generate identity).run)
  let mut st ← requireOk "initialize" (State.init role .empty cfg.static)
  let payload ← requireOk "sign" (← (build identity st.sPub).run)
  let random ← requireOk "entropy" (← (Crypto.Rng.system.bytes 32).run)
  let some ephemeral := Bytes32.ofByteArray? random | throw (IO.userError "bad key size")
  -- Supply the reply payload only after reading the remote message. Otherwise
  -- one call to step can both read and write, hiding the intermediate hash.
  let mut events : List Event := match role with
    | .initiator => [.entropy ephemeral, .«local» ⟨.empty⟩]
    | .responder => [.entropy ephemeral]
  let mut hashes := #[]
  let mut remote : Option PeerId := none
  repeat
    let event ← match events with
      | next :: rest =>
        events := rest
        pure next
      | [] => do
        let (_, msg) ← readFrame
        pure (Event.bytes ⟨msg⟩)
    let (next, actions) ← requireOk "handshake" (step st event)
    st := next
    unless actions.isEmpty do
      hashes := hashes.push (Bytes.toHex st.sym.h.bytes)
    for action in actions do
      match action with
      | .write frame => writeFrame frame.bytes
      | .payload _ none => events := [.«local» ⟨payload⟩]
      | .payload p (some key) =>
        let verified ← requireOk "identity" (verify key p.bytes)
        unless verified.peer.toString == expected do
          throw (IO.userError s!"unexpected peer {verified.peer}")
        remote := some verified.peer
        if hashes.size == 2 then events := [.«local» ⟨payload⟩]
      | .complete c =>
        let some peer := remote | throw (IO.userError "missing peer identity")
        return (c, peer, Bytes.toHex st.sym.h.bytes, hashes)

private def roundBytes (arg : String) : IO ByteArray := do
  let some n := arg.toNat? | throw (IO.userError "invalid size")
  unless 1 ≤ n && n ≤ 131039 do throw (IO.userError "transport size outside test range")
  let mut out := ByteArray.emptyWithCapacity n
  for i in [:n] do out := out.push (UInt8.ofNat ((n + i) % 251))
  return out

private def exchange (c : Completion) (control : Bool) (sizes : List String) : IO Unit := do
  let mut send := c.send
  let mut recv := c.recv
  let octets : ByteArray := ⟨(Array.range 256).map Nat.toUInt8⟩
  let large := (String.join (List.replicate 512 "noise-xx")).toUTF8
  let rounds ← if sizes.isEmpty then pure ["ethlib".toUTF8, octets, large] else sizes.mapM roundBytes
  for expected in rounds do
    if control then
      let (next, frames) ← requireOk "seal" (Transport.sealFrames send expected)
      send := next
      writeFrame frames
    let mut plaintext := ByteArray.empty
    while plaintext.size < expected.size do
      let (header, body) ← readFrame
      let (next, part, rest) ← requireOk "open" (Transport.openFrames recv (header ++ body))
      unless rest.isEmpty do throw (IO.userError "incomplete frame")
      recv := next
      plaintext := plaintext ++ part
    unless plaintext == expected do
      throw (IO.userError s!"plaintext differs for {expected.size} bytes")
    if !control then
      let (next, frames) ← requireOk "echo" (Transport.sealFrames send plaintext)
      send := next
      writeFrame frames

private def run (role : Libp2p.Core.Role) (expected : String) (control : Bool)
    (sizes : List String := []) : IO Unit := do
  -- Public fixture identities only. The control drives the exchange as peer 1.
  let secret : ByteArray := ⟨(Array.replicate 31 0).push (if control then 1 else 2)⟩
  let identity ← requireOk "private key" (PrivKey.ofData? .secp256k1 secret)
  let localPeer ← requireOk "local peer" (identity.toPublic.bind PeerId.ofPubKey)
  let (completion, remote, digest, hashes) ← handshake role identity expected
  exchange completion control sizes
  IO.eprintln (Lean.Json.mkObj [
    ("local_peer", Lean.toJson localPeer.toString),
    ("remote_peer", Lean.toJson remote.toString),
    ("handshake_hashes", Lean.toJson hashes),
    ("handshake_hash", Lean.toJson digest)]).compress

def main (args : List String) : IO Unit := do
  match args with
  | ["initiator", peer] => run .initiator peer false
  | ["responder", peer] => run .responder peer false
  | ["initiator", peer, "--control"] => run .initiator peer true
  | "initiator" :: peer :: "--transport" :: first :: rest => run .initiator peer false (first :: rest)
  | "responder" :: peer :: "--transport" :: first :: rest => run .responder peer false (first :: rest)
  | _ => throw (IO.userError "usage: leanp2p-peer <initiator|responder> <peer-id> [--control | --transport SIZE ...]")
