import EthLib.Networking.Proofs.Noise
import Lean.Data.Json

open EthLib.Networking EthLib.Networking.Noise

namespace Conformance

/-- Observable conclusions of EthLib's `complete_authenticates`, before application policy. -/
structure Observation where
  stepThree : Bool
  staticBound : Bool
  signatureVerified : Bool
  peerIdDerived : Bool
deriving DecidableEq, Lean.ToJson

def passed : Observation := ⟨true, true, true, true⟩

/-- Replay the saved read locally. No secret keys or decrypted transcripts leave the oracle. -/
def observe (s : Libp2pState) (key : Key) (publicKey peerId signature : ByteArray) :
    Observation :=
  let bound := match s.remoteMessage with
    | none => false
    | some (before, msg) => match readMessage before msg with
      | .error _ => false
      | .ok (received, _) =>
        decide (received.remoteStatic = some key ∧ s.handshake.remoteStatic = some key)
  ⟨decide (s.handshake.step = 3), bound, Libp2p.verify publicKey (signedStatic key) signature,
    decide (peerId = Libp2p.peerId publicKey)⟩

/-- Every successful EthLib completion satisfies the executable checks in the report. -/
theorem complete_observed (s : Libp2pState) (key : Key) (publicKey peerId signature : ByteArray)
    (extensions : Option ByteArray)
    (h : complete s = .ok (key, publicKey, peerId, signature, extensions)) :
    observe s key publicKey peerId signature = passed := by
  obtain ⟨step, before, msg, received, payload, saved, replay, remote, stored, verified, derived⟩ :=
    complete_authenticates s key publicKey peerId signature extensions h
  simp [observe, passed, step, saved, replay, remote, stored, verified, derived]

/-- The phase check precedes all identity processing, even if the state has a saved message. -/
theorem incomplete_wrong_phase (s : Libp2pState) (h : s.handshake.step ≠ 3) :
    complete s = .error .wrongPhase := by
  simp [complete, h, throw, throwThe, MonadExceptOf.throw]

/-- Once a payload has decoded, failure of EthLib's signature check gives the identity error. -/
theorem signature_rejected (key : Key) (bytes : ByteArray) (p : Payload)
    (decoded : decodePayload bytes = .ok p)
    (invalid : Libp2p.verify p.publicKey (signedStatic key) p.signature = false) :
    authenticatePayload key bytes = .error .identity := by
  simp [authenticatePayload, decoded, invalid, Bind.bind, Except.bind, throw, throwThe,
    MonadExceptOf.throw]

end Conformance
