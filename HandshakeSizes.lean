import PayloadOrder

open EthLib.Base EthLib.Networking EthLib.Networking.Noise EthLib.Cryptography

namespace Conformance

/-!
The protobuf [length prefix](https://protobuf.dev/programming-guides/encoding/#length-types)
counts the value of one field. The [libp2p frame][wire] counts the entire Noise message,
including the XX tokens and authentication tags from Noise revision 34, §§5.3 and 7.5.

[wire]: https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#wire-format
-/

/-- Decoding a successfully encoded payload recovers all fields, including any extension bytes. -/
theorem encoded_payload_roundtrip (p : Payload) (bytes : ByteArray)
    (encoded : encodePayload p = .ok bytes) :
    decodePayload bytes = .ok p := by
  obtain ⟨order, fits⟩ := encode_payload_order p bytes encoded
  exact decode_payload_order p bytes order fits

/-- Given a valid signature, authenticating the encoded payload returns the peer ID and
the original extension bytes for every size that the encoder accepts. -/
theorem encoded_payload_remote_info (staticKey : Key) (p : Payload) (bytes : ByteArray)
    (encoded : encodePayload p = .ok bytes)
    (verified : Libp2p.verify p.publicKey (signedStatic staticKey) p.signature = true) :
    (authenticatePayload staticKey bytes).map remoteInfo =
      .ok (p.publicKey, Libp2p.peerId p.publicKey, p.signature, p.extensions) := by
  obtain ⟨order, fits⟩ := encode_payload_order p bytes encoded
  exact remote_info_order staticKey p bytes order fits verified

open Encoding.Varint in
private theorem varint_width (n : Nat) (fits : n ≤ 65535) :
    (encode n.toUInt64).length = if n < 128 then 1 else if n < 16384 then 2 else 3 := by
  have bound : n < 2 ^ 64 := by omega
  unfold encode
  rw [Nat.toUInt64, UInt64.toNat_ofNat_of_lt' bound]
  change (encodeAux n 10).length = _
  rw [encodeAux.eq_2]
  change (if n < 128 then [_] else _ :: encodeAux (n / 128) 9).length = _
  split
  · rfl
  rw [List.length_cons, encodeAux.eq_2]
  change (if n / 128 < 128 then [_] else _ :: encodeAux (n / 128 / 128) 8).length + 1 = _
  split
  · rw [ite_eq_left (by omega)]
    rfl
  have last : n / 128 / 128 < groupSize := by change _ < 128; omega
  rw [List.length_cons, encodeAux.eq_2, ite_eq_left last, ite_eq_right (by omega)]
  rfl

/-- A payload field has a one-byte tag and a base-128 length. The length gains a byte
at 128 and 16,384. Neither 256 nor 32,768 changes its width. -/
theorem payload_field_size (tag : UInt8) (v : ByteArray) (fits : v.size ≤ 65535) :
    (payloadField tag v).size =
      1 + (if v.size < 128 then 1 else if v.size < 16384 then 2 else 3) + v.size := by
  unfold payloadField
  rw [ByteArray.size_append, ByteArray.size_append, ← varint_width v.size fits]
  change 1 + (Encoding.Varint.encode v.size.toUInt64).toArray.size + v.size = _
  rw [List.size_toArray]

/-- Adding an extension to a signed key and signature succeeds whenever the three
encoded fields fit. The limit here applies to the payload before Noise encryption. -/
theorem encode_payload_with_extension (key sig ext base : ByteArray)
    (encoded : encodePayload ⟨key, sig, none⟩ = .ok base)
    (fits : base.size + 1 + (if ext.size < 128 then 1 else if ext.size < 16384 then 2 else 3)
      + ext.size ≤ 65535) :
    encodePayload ⟨key, sig, some ext⟩ = .ok (base ++ payloadField 0x22 ext) := by
  simp only [encodePayload, Bind.bind, Except.bind, throw, throwThe, MonadExceptOf.throw,
    Pure.pure, Except.pure, ByteArray.append_empty] at encoded
  split at encoded
  · cases encoded
  split at encoded
  · cases encoded
    have hk := field_size 0x0a key
    have hs := field_size 0x12 sig
    rw [ByteArray.size_append] at fits
    have raw : ¬key.size + sig.size + ext.size > 65535 := by omega
    have total : (payloadField 0x0a key).size + (payloadField 0x12 sig).size +
        (payloadField 0x22 ext).size ≤ 65535 := by
      rw [payload_field_size 0x22 ext (by omega)]
      omega
    simp [encodePayload, raw, total, Pure.pure, Except.pure]
  · cases encoded

private theorem pack_size {n : Nat} (v : Vector UInt8 n) : (packBytes v).size = n :=
  v.size_toArray

open ChaCha20Poly1305 in
private theorem ciphertext_size (key : Noise.Key) (nonce : Nonce) (aad plain cipher : ByteArray)
    (tag : Tag) (ok : encrypt key nonce aad plain = .ok (cipher, tag)) :
    cipher.size = plain.size := by
  cases h : checkLengths aad.size plain.size with
  | error e => simp [encrypt, h, Bind.bind, Except.bind] at ok
  | ok _ =>
    cases hc : crypt key 1 nonce plain with
    | error e => simp [encrypt, h, hc, Bind.bind, Except.bind] at ok
    | ok data =>
      simp [encrypt, h, hc, Bind.bind, Except.bind, Pure.pure, Except.pure] at ok
      rw [← ok.1]
      unfold crypt at hc
      split at hc
      · contradiction
      cases hc
      exact xorByteArray_size _ _

private theorem keyed_size (s : CipherState) (key : Key) (aad plain cipher : ByteArray)
    (next : CipherState) (keyed : s.key = some key)
    (ok : encryptWithAd s aad plain = .ok (next, cipher)) :
    cipher.size = plain.size + 16 := by
  simp only [encryptWithAd, keyed, Bind.bind, Except.bind, throw, throwThe,
    MonadExceptOf.throw, Pure.pure, Except.pure] at ok
  split at ok
  · cases ok
  split at ok
  · cases ok
  cases h : ChaCha20Poly1305.encrypt key (cipherNonce s.nonce) aad plain with
  | error e => simp [h, Except.mapError] at ok
  | ok pair =>
    obtain ⟨ct, tag⟩ := pair
    simp [h, Except.mapError] at ok
    rw [← ok.2, ByteArray.size_append, pack_size, ciphertext_size key _ aad plain ct tag h]

private theorem encrypt_hash_size (s next : SymmetricState) (plain cipher : ByteArray)
    (keyed : s.cipher.key.isSome = true)
    (ok : encryptAndHash s plain = .ok (next, cipher)) :
    cipher.size = plain.size + 16 := by
  obtain ⟨key, hk⟩ := Option.isSome_iff_exists.mp keyed
  cases h : encryptWithAd s.cipher (packBytes s.hash) plain with
  | error e => simp [encryptAndHash, h, Bind.bind, Except.bind] at ok
  | ok pair =>
    obtain ⟨state, data⟩ := pair
    simp [encryptAndHash, h, Bind.bind, Except.bind, Pure.pure, Except.pure] at ok
    rw [← ok.2]
    exact keyed_size _ _ _ _ _ _ hk h

private theorem mixed_keyed (s : SymmetricState) (input : Key) :
    (mixKey s input).cipher.key.isSome = true := by
  rfl

/-- XX message 2 includes a 32-byte ephemeral key, a 48-byte encrypted static key
and the 16-byte payload tag in addition to the payload bytes. -/
theorem xx_message_two_size (s next : HandshakeState) (payload message : ByteArray)
    (role : s.initiator = false) (step : s.step = 1)
    (ok : writeMessage s payload = .ok (next, message)) :
    message.size = payload.size + 96 ∧ message.size ≤ 65535 := by
  simp only [writeMessage, role, step, Bind.bind, Except.bind, throw, throwThe,
    MonadExceptOf.throw, Pure.pure, Except.pure] at ok
  split at ok
  · cases ok
  rename_i _ header hh
  split at hh
  · cases hh
  rename_i fits
  split at hh
  · cases hh
  split at hh
  · cases hh
  rename_i _ static hs
  have static_size := encrypt_hash_size _ static.1 _ static.2 (mixed_keyed _ _) hs
  rw [pack_size] at static_size
  have hh' := Except.ok.inj hh
  have keyed : header.1.cipher.key.isSome = true := by
    rw [← hh']
    exact mixed_keyed _ _
  have header_size : header.2.size = 80 := by
    rw [← hh']
    simp only [ByteArray.size_append, pack_size, static_size]
  split at ok
  · cases ok
  rename_i _ ciphertext hc
  have body_size := encrypt_hash_size _ ciphertext.1 _ ciphertext.2 keyed hc
  have body := (Prod.mk.inj (Except.ok.inj ok)).2
  rw [← body, ByteArray.size_append, header_size, body_size]
  omega

/-- XX message 3 starts with a 48-byte encrypted static key. The payload tag adds
another 16 bytes. The handshake cipher must already have a key when the write starts. -/
theorem xx_message_three_size (s next : HandshakeState) (payload message : ByteArray)
    (role : s.initiator = true) (step : s.step = 2)
    (keyedStatic : s.symmetric.cipher.key.isSome = true)
    (ok : writeMessage s payload = .ok (next, message)) :
    message.size = payload.size + 64 ∧ message.size ≤ 65535 := by
  simp only [writeMessage, role, step, Bind.bind, Except.bind, throw, throwThe,
    MonadExceptOf.throw, Pure.pure, Except.pure] at ok
  split at ok
  · cases ok
  rename_i _ header hh
  split at hh
  · cases hh
  rename_i fits
  split at hh
  · cases hh
  split at hh
  · cases hh
  rename_i _ static hs
  have static_size := encrypt_hash_size _ static.1 _ static.2 keyedStatic hs
  rw [pack_size] at static_size
  have hh' := Except.ok.inj hh
  have keyed : header.1.cipher.key.isSome = true := by
    rw [← hh']
    exact mixed_keyed _ _
  have header_size : header.2.size = 48 := by
    rw [← hh']
    exact static_size
  split at ok
  · cases ok
  rename_i _ ciphertext hc
  have body_size := encrypt_hash_size _ ciphertext.1 _ ciphertext.2 keyed hc
  have body := (Prod.mk.inj (Except.ok.inj ok)).2
  rw [← body, ByteArray.size_append, header_size, body_size]
  omega

end Conformance
