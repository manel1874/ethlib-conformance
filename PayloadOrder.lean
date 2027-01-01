import Transport

open EthLib.Networking EthLib.Networking.Noise

namespace Conformance

/-!
Field order in `NoiseHandshakePayload`.

The [libp2p schema][schema]
assigns fields 1, 2 and 4 to the identity key, signature and optional extensions.
The [protobuf field order rule](https://protobuf.dev/programming-guides/encoding/#field-order)
allows any ordering of these distinct fields.

[schema]: https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload
-/

/-- All orders of the two identity fields and, when present, the extension field. -/
def payloadOrders (p : Payload) : List ByteArray :=
  let k := payloadField 0x0a p.publicKey
  let s := payloadField 0x12 p.signature
  match p.extensions with
  | none => [k ++ s, s ++ k]
  | some value =>
    let e := payloadField 0x22 value
    [k ++ s ++ e, k ++ e ++ s, s ++ k ++ e, s ++ e ++ k, e ++ k ++ s, e ++ s ++ k]

/-- EthLib's normal encoder always chooses one of the tested field orders. -/
theorem encode_payload_order (p : Payload) (bytes : ByteArray)
    (encoded : encodePayload p = .ok bytes) :
    bytes ∈ payloadOrders p ∧ bytes.size ≤ 65535 := by
  rcases p with ⟨k, s, _ | e⟩ <;>
    simp only [encodePayload, Bind.bind, Except.bind, throw, throwThe, MonadExceptOf.throw,
      Pure.pure, Except.pure, ByteArray.append_empty] at encoded <;>
    split at encoded <;> first | contradiction | split at encoded
  all_goals cases encoded <;> exact ⟨List.mem_cons_self, by assumption⟩

-- Reading the length must leave the field value and all subsequent fields intact.
open Encoding.Varint in
private theorem read_varint_aux (fuel n : Nat) (rest : List UInt8)
    (pos : 0 < fuel) (fits : n < 128 ^ fuel) :
    payloadVarint.go fuel (encodeAux n fuel ++ rest) = .ok (n, rest) := by
  induction fuel generalizing n with
  | zero => omega
  | succ fuel ih =>
    rw [encodeAux.eq_2]
    change (payloadVarint.go _ ((if n < 128 then [UInt8.ofNat n] else
      UInt8.ofNat (n % 128 + 128) :: encodeAux (n / 128) fuel) ++ rest)) = _
    split
    next small =>
      rw [List.singleton_append, payloadVarint.go.eq_3,
        UInt8.toNat_ofNat_of_lt' (by change n < 256; omega), ite_eq_left small]
      rfl
    next large =>
      have byte : n % 128 + 128 < UInt8.size := by change _ < 256; omega
      have more : 0 < fuel := by
        cases fuel with
        | zero => change n < 128 at fits; omega
        | succ => omega
      have bound : n / 128 < 128 ^ fuel := by
        rw [Nat.div_lt_iff_lt_mul (by decide), ← Nat.pow_succ]
        exact fits
      rw [List.cons_append, payloadVarint.go.eq_3, UInt8.toNat_ofNat_of_lt' byte,
        ite_eq_right (by omega), ih _ more bound]
      change Except.ok ((n % 128 + 128) % 128 + 128 * (n / 128), rest) = _
      rw [Nat.add_mod_right, Nat.mod_mod, Nat.mod_add_div]

private theorem read_length (n : Nat) (rest : List UInt8) (fits : n ≤ 65535) :
    payloadVarint (Encoding.Varint.encode n.toUInt64 ++ rest) = .ok (n, rest) := by
  have bound : n < 2 ^ 64 := by omega
  unfold payloadVarint Encoding.Varint.encode
  rw [Nat.toUInt64, UInt64.toNat_ofNat_of_lt' bound]
  simp only [Encoding.Varint.maxLength, read_varint_aux 10 n rest (by decide) (by omega),
    Bind.bind, Except.bind, ite_eq_left bound, Pure.pure, Except.pure]

private theorem read_value (v : ByteArray) (rest : List UInt8) (fits : v.size ≤ 65535) :
    payloadBytes (Encoding.Varint.encode v.size.toUInt64 ++ (v.data.toList ++ rest)) =
      .ok (v, rest) := by
  have len : v.data.toList.length = v.size := by simp
  have bound : v.size ≤ (v.data.toList ++ rest).length := by simp
  have take : (v.data.toList ++ rest).take v.size = v.data.toList :=
    len ▸ List.take_left
  have drop : (v.data.toList ++ rest).drop v.size = rest :=
    len ▸ List.drop_left
  unfold payloadBytes
  rw [read_length _ _ fits]
  simp only [Bind.bind, Except.bind, ite_eq_left bound, take, drop, Array.toArray_toList,
    Pure.pure, Except.pure]

private theorem field_bytes (tag : UInt8) (v : ByteArray) (rest : List UInt8) :
    (payloadField tag v).data.toList ++ rest = tag ::
      (Encoding.Varint.encode v.size.toUInt64 ++ (v.data.toList ++ rest)) := by
  simp [payloadField, List.append_assoc]

private theorem read_key (fuel : Nat) (v : ByteArray) (rest : List UInt8) (p : Payload)
    (fits : v.size ≤ 65535) :
    decodePayload.go (fuel + 1) ((payloadField 0x0a v).data.toList ++ rest) p =
      decodePayload.go fuel rest { p with publicKey := v } := by
  rw [field_bytes, decodePayload.go.eq_3]
  have tag (xs : List UInt8) : payloadVarint (0x0a :: xs) = .ok (10, xs) := by rfl
  rw [tag]
  simp only [Bind.bind, Except.bind, read_value v rest fits]
  rfl

private theorem read_signature (fuel : Nat) (v : ByteArray) (rest : List UInt8) (p : Payload)
    (fits : v.size ≤ 65535) :
    decodePayload.go (fuel + 1) ((payloadField 0x12 v).data.toList ++ rest) p =
      decodePayload.go fuel rest { p with signature := v } := by
  rw [field_bytes, decodePayload.go.eq_3]
  have tag (xs : List UInt8) : payloadVarint (0x12 :: xs) = .ok (18, xs) := by rfl
  rw [tag]
  simp only [Bind.bind, Except.bind, read_value v rest fits]
  rfl

private theorem read_extension (fuel : Nat) (v : ByteArray) (rest : List UInt8) (p : Payload)
    (fits : v.size ≤ 65535) :
    decodePayload.go (fuel + 1) ((payloadField 0x22 v).data.toList ++ rest) p =
      decodePayload.go fuel rest { p with extensions := some (p.extensions.getD .empty ++ v) } := by
  rw [field_bytes, decodePayload.go.eq_3]
  have tag (xs : List UInt8) : payloadVarint (0x22 :: xs) = .ok (34, xs) := by rfl
  rw [tag]
  simp only [Bind.bind, Except.bind, read_value v rest fits]
  rfl

private theorem field_size (tag : UInt8) (v : ByteArray) :
    1 + v.size ≤ (payloadField tag v).size := by
  unfold payloadField
  rw [ByteArray.size_append, ByteArray.size_append]
  change 1 + v.size ≤ 1 + _ + v.size
  omega

-- The decoder uses the byte count as its recursion budget. Each field consumes one step.
private theorem decode_pair {a b : ByteArray} {t u : UInt8} {p : Payload}
    (fits : (payloadField t a ++ payloadField u b).size ≤ 65535)
    (h : ∀ fuel, a.size ≤ 65535 → b.size ≤ 65535 →
      decodePayload.go (fuel + 2)
        ((payloadField t a).data.toList ++ ((payloadField u b).data.toList ++ [])) {} = .ok p) :
    decodePayload (payloadField t a ++ payloadField u b) = .ok p := by
  unfold decodePayload
  rw [ite_eq_left fits, ByteArray.data_append, Array.toList_append]
  have ha := field_size t a
  have hb := field_size u b
  rw [ByteArray.size_append] at fits ⊢
  have fuel : 2 ≤ (payloadField t a).size + (payloadField u b).size := by omega
  obtain ⟨n, hn⟩ := Nat.exists_eq_add_of_le fuel
  rw [hn, Nat.add_comm]
  simpa only [List.append_nil] using h n (by omega) (by omega)

private theorem decode_triple {a b c : ByteArray} {t u w : UInt8} {p : Payload}
    (fits : (payloadField t a ++ payloadField u b ++ payloadField w c).size ≤ 65535)
    (h : ∀ fuel, a.size ≤ 65535 → b.size ≤ 65535 → c.size ≤ 65535 →
      decodePayload.go (fuel + 3)
        ((payloadField t a).data.toList ++ ((payloadField u b).data.toList ++
          ((payloadField w c).data.toList ++ []))) {} = .ok p) :
    decodePayload (payloadField t a ++ payloadField u b ++ payloadField w c) = .ok p := by
  unfold decodePayload
  rw [ite_eq_left fits]
  have ha := field_size t a
  have hb := field_size u b
  have hc := field_size w c
  simp only [ByteArray.size_append, ByteArray.data_append, Array.toList_append] at fits ⊢
  have fuel : 3 ≤ (payloadField t a).size + (payloadField u b).size +
      (payloadField w c).size := by omega
  obtain ⟨n, hn⟩ := Nat.exists_eq_add_of_le fuel
  rw [hn, Nat.add_comm]
  simpa only [List.append_nil, List.append_assoc] using h n (by omega) (by omega) (by omega)

/-- Each ordering of distinct known fields that fits the decoder's byte limit returns
the same public key, signature and optional extension bytes. -/
theorem decode_payload_order (p : Payload) (bytes : ByteArray) (order : bytes ∈ payloadOrders p)
    (fits : bytes.size ≤ 65535) : decodePayload bytes = .ok p := by
  rcases p with ⟨k, s, _ | e⟩ <;>
    simp only [payloadOrders, List.mem_cons, List.not_mem_nil, or_false] at order
  · rcases order with rfl | rfl <;> apply decode_pair fits <;> intro fuel ha hb <;>
      simp only [read_key, read_signature, ha, hb, decodePayload.go.eq_1]
  · rcases order with rfl | rfl | rfl | rfl | rfl | rfl <;>
      apply decode_triple fits <;> intro fuel ha hb hc <;>
      simp only [read_key, read_signature, read_extension, ha, hb, hc, decodePayload.go.eq_1,
        Option.getD_none, ByteArray.empty_append]

/-- With the same remote static key, permuting fields preserves both successful and
unsuccessful authentication results. -/
theorem authenticate_payload_order (staticKey : Key) (p : Payload) (left right : ByteArray)
    (hl : left ∈ payloadOrders p) (hr : right ∈ payloadOrders p)
    (fl : left.size ≤ 65535) (fr : right.size ≤ 65535) :
    authenticatePayload staticKey left = authenticatePayload staticKey right := by
  unfold authenticatePayload
  rw [decode_payload_order p left hl fl, decode_payload_order p right hr fr]

/-- Every permitted order of a verified payload yields the same peer ID and remote data. -/
theorem remote_info_order (staticKey : Key) (p : Payload) (bytes : ByteArray)
    (order : bytes ∈ payloadOrders p) (fits : bytes.size ≤ 65535)
    (verified : Libp2p.verify p.publicKey (signedStatic staticKey) p.signature = true) :
    (authenticatePayload staticKey bytes).map remoteInfo =
      .ok (p.publicKey, Libp2p.peerId p.publicKey, p.signature, p.extensions) := by
  unfold authenticatePayload
  rw [decode_payload_order p bytes order fits]
  simp only [Bind.bind, Except.bind, dite_eq_left verified, Pure.pure, Except.pure]
  rfl

end Conformance
