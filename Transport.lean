import Authentication
import EthLib.Base.Proofs.BigEndian

open EthLib.Base EthLib.Networking EthLib.Networking.Noise

namespace Conformance

/-- A libp2p channel for the authenticated peer, with ciphers in local send and receive order. -/
structure Channel where
  staticKey : Key
  publicKey : ByteArray
  peerId : ByteArray
  signature : ByteArray
  extensions : Option ByteArray
  tx : CipherState
  rx : CipherState

/-- Apply caller identity policy to the libp2p result before exposing the Noise transport.
See noise-libp2p "Encryption and I/O" and Noise revision 34 §§5.2–5.3. -/
def authenticatedTransport (s : Libp2pState) (expected : ByteArray) : Except NoiseError Channel := do
  let (key, pub, peer, sig, ext) ← complete s
  if peer ≠ expected then throw .identity
  let (tx, rx) ← transport s.handshake
  return ⟨key, pub, peer, sig, ext, tx, rx⟩

/-- No transport is available before the three XX messages have completed. -/
theorem incomplete_transport (s : Libp2pState) (expected : ByteArray)
    (h : s.handshake.step ≠ 3) :
    authenticatedTransport s expected = .error .wrongPhase := by
  simp [authenticatedTransport, incomplete_wrong_phase s h, Bind.bind, Except.bind]

/-- A valid identity for a different peer cannot pass the caller's check. -/
theorem unexpected_peer (s : Libp2pState) (expected : ByteArray) (k : Key)
    (pub peer sig : ByteArray) (ext : Option ByteArray)
    (hc : complete s = .ok (k, pub, peer, sig, ext)) (hne : peer ≠ expected) :
    authenticatedTransport s expected = .error .identity := by
  simp [authenticatedTransport, hc, hne, Bind.bind, Except.bind, throw, throwThe,
    MonadExceptOf.throw]

/-- Every successful completion for the expected peer can start transport. -/
theorem expected_peer_starts_transport (s : Libp2pState) (k : Key)
    (pub expected sig : ByteArray) (ext : Option ByteArray)
    (hc : complete s = .ok (k, pub, expected, sig, ext)) :
    ∃ ch, authenticatedTransport s expected = .ok ch := by
  have step := (complete_authenticates _ _ _ _ _ _ hc).1
  simp [authenticatedTransport, hc, transport, step, Bind.bind, Except.bind, Pure.pure,
    Except.pure]

/-- The wrapper returns exactly the identity and directional ciphers from the same state. -/
theorem channel_result (s : Libp2pState) (expected : ByteArray) (ch : Channel)
    (h : authenticatedTransport s expected = .ok ch) :
    complete s = .ok (ch.staticKey, ch.publicKey, ch.peerId, ch.signature, ch.extensions) ∧
    ch.peerId = expected ∧ transport s.handshake = .ok (ch.tx, ch.rx) := by
  cases hc : complete s with
  | error e => simp [authenticatedTransport, hc, Bind.bind, Except.bind] at h
  | ok result =>
    obtain ⟨k, pub, peer, sig, ext⟩ := result
    by_cases he : peer = expected
    · simp [authenticatedTransport, hc, he, Bind.bind, Except.bind, Pure.pure, Except.pure] at h
      cases ht : transport s.handshake with
      | error e => simp [ht] at h
      | ok pair =>
        obtain ⟨tx, rx⟩ := pair
        simp [ht] at h
        cases h
        simp [he]
    · rw [unexpected_peer s expected k pub peer sig ext hc he] at h
      cases h

/-- The channel belongs to the expected peer and starts with two keyed zero nonces. -/
theorem authenticated_transport_sound (s : Libp2pState) (expected : ByteArray) (ch : Channel)
    (h : authenticatedTransport s expected = .ok ch) :
    s.handshake.step = 3 ∧ s.handshake.remoteStatic = some ch.staticKey ∧
    Libp2p.verify ch.publicKey (signedStatic ch.staticKey) ch.signature = true ∧
    ch.peerId = Libp2p.peerId ch.publicKey ∧ ch.peerId = expected ∧
    ch.tx.key.isSome = true ∧ ch.rx.key.isSome = true ∧ ch.tx.nonce = 0 ∧ ch.rx.nonce = 0 := by
  obtain ⟨hc, he, ht⟩ := channel_result s expected ch h
  obtain ⟨step, _, _, _, _, _, _, _, stored, verified, derived⟩ :=
    complete_authenticates _ _ _ _ _ _ hc
  refine ⟨step, stored, verified, derived, he, ?_⟩
  cases hi : s.handshake.initiator <;> simp [transport, step, hi] at ht <;>
    simp [← ht.1, ← ht.2, Noise.split, initializeKey]

/-- Opposite roles use complementary directions when their final chaining keys agree. -/
theorem complementary_directions (i r : Libp2pState) (ei er : ByteArray) (ci cr : Channel)
    (hi : authenticatedTransport i ei = .ok ci) (hr : authenticatedTransport r er = .ok cr)
    (init : i.handshake.initiator = true) (resp : r.handshake.initiator = false)
    (same : i.handshake.symmetric.chainingKey = r.handshake.symmetric.chainingKey) :
    ci.tx = cr.rx ∧ ci.rx = cr.tx := by
  have ti := (channel_result i ei ci hi).2.2
  have tr := (channel_result r er cr hr).2.2
  have si := (authenticated_transport_sound i ei ci hi).1
  have sr := (authenticated_transport_sound r er cr hr).1
  simp [transport, si, init, Noise.split, same] at ti
  simp [transport, sr, resp, Noise.split] at tr
  exact ⟨ti.1.symm.trans tr.2, ti.2.symm.trans tr.1⟩

/-- The two-byte prefix is outside the 65,535-byte limit on a Noise message. -/
theorem frame_size (body wire : ByteArray) (h : frame body = .ok wire) :
    body.size ≤ 65535 ∧ wire.size = 2 + body.size := by
  unfold frame at h
  split at h
  next fits =>
    cases h
    refine ⟨fits, ?_⟩
    rw [ByteArray.size_append]
    exact congrArg (· + body.size) (show (natToBytes 2 body.size).toArray.size = 2 by
      rw [List.size_toArray, natToBytes_length])
  · cases h

/-- All legal lengths round-trip, including those with the top bit of the prefix set. -/
theorem frame_roundtrip (body : ByteArray) (fits : body.size ≤ 65535) :
    (frame body >>= unframe) = .ok body := by
  let header : ByteArray := ⟨(natToBytes 2 body.size).toArray⟩
  have framed : frame body = .ok (header ++ body) := by simp [frame, fits, header]
  have hsize : header.size = 2 := by
    change (natToBytes 2 body.size).toArray.size = 2
    rw [List.size_toArray, natToBytes_length]
  have bytes : 2 ≤ (header ++ body).size := by rw [ByteArray.size_append, hsize]; omega
  have head : (readBytes (header ++ body) 0 2 bytes).toList = natToBytes 2 body.size := by
    apply List.ext_getElem
    · simp [natToBytes_length]
    · intro i _ hi
      have bound : i < header.data.size := by simpa [header] using hi
      simp only [Vector.getElem_toList, readBytes, Vector.getElem_ofFn, Nat.zero_add,
        ByteArray.data_append, Array.getElem_append_left bound]
      simp [header]
  have fits16 : body.size < 256 ^ 2 := by omega
  have total : body.size + 2 = (header ++ body).size := by
    rw [ByteArray.size_append, hsize, Nat.add_comm]
  rw [framed]
  change unframe (header ++ body) = _
  unfold unframe
  rw [dite_eq_left bytes]
  simp only [head, bytesToNat_natToBytes_of_lt fits16, ite_eq_left total]
  rw [ByteArray.extract_append_eq_right hsize.symm ByteArray.size_append]
  rfl

/-- Successful keyed encryption preserves the key and consumes one nonce, Noise §5.1. -/
theorem encrypt_keyed_step (s next : CipherState) (key : Key)
    (aad plaintext ciphertext : ByteArray) (keyed : s.key = some key)
    (ok : encryptWithAd s aad plaintext = .ok (next, ciphertext)) :
    next.key = s.key ∧ next.nonce = s.nonce + 1 ∧ s.nonce ≠ 2 ^ 64 - 1 ∧
      plaintext.size + 16 ≤ 65535 := by
  simp only [encryptWithAd, keyed, Bind.bind, Except.bind, throw, throwThe,
    MonadExceptOf.throw, Pure.pure, Except.pure] at ok
  split at ok
  · cases ok
  next fits =>
    split at ok
    · cases ok
    next available =>
      split at ok
      · cases ok
      · cases ok
        exact ⟨keyed.symm, rfl, available, Nat.le_of_not_gt fits⟩

/-- Successful keyed decryption preserves the key and consumes one nonce, Noise §5.1. -/
theorem decrypt_keyed_step (s next : CipherState) (key : Key)
    (aad ciphertext plaintext : ByteArray) (keyed : s.key = some key)
    (ok : decryptWithAd s aad ciphertext = .ok (next, plaintext)) :
    next.key = s.key ∧ next.nonce = s.nonce + 1 ∧ s.nonce ≠ 2 ^ 64 - 1 ∧
      16 ≤ ciphertext.size ∧ ciphertext.size ≤ 65535 := by
  simp only [decryptWithAd, keyed, Bind.bind, Except.bind, throw, throwThe,
    MonadExceptOf.throw, Pure.pure, Except.pure] at ok
  split at ok
  · cases ok
  next fits =>
    split at ok
    · cases ok
    next available =>
      split at ok
      next tagged =>
        split at ok
        · cases ok
        · cases ok
          exact ⟨keyed.symm, rfl, available, tagged, Nat.le_of_not_gt fits⟩
      · cases ok

end Conformance
