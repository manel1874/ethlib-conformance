import PayloadOrder

open EthLib.Networking EthLib.Networking.Noise

namespace Conformance

/-!
The [libp2p handshake schema][schema] assigns fields 1, 2 and 4.
The [protobuf wire format][wire] lets readers skip fields outside the schema
by reading their wire types. This study inserts field 15 at each boundary.

[schema]: https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload
[wire]: https://protobuf.dev/programming-guides/encoding/#message-structure
-/

/-- Field 15 encoded separately as a varint, fixed64, bytes and fixed32. -/
private def unknownFields : List ByteArray :=
  [⟨#[0x78, 0x96, 1]⟩, ⟨#[0x79, 1, 2, 3, 4, 5, 6, 7, 8]⟩,
   ⟨#[0x7a, 3, 1, 2, 3]⟩, ⟨#[0x7d, 1, 2, 3, 4]⟩]

/-- Insert a field at a boundary of the key, signature and extension fields. -/
def fieldInsertions (p : Payload) (field : ByteArray) : List ByteArray :=
  match p.extensions with
  | none => []
  | some value =>
    let k := payloadField 0x0a p.publicKey
    let s := payloadField 0x12 p.signature
    let e := payloadField 0x22 value
    [field ++ k ++ s ++ e, k ++ field ++ s ++ e, k ++ s ++ field ++ e, k ++ s ++ e ++ field]

/-- Insert one unknown field before, between or after the three known fields. -/
def unknownPayloads (p : Payload) : List ByteArray :=
  unknownFields.flatMap (fieldInsertions p)

/-- A non-group field with an unknown tag whose value ends at the original suffix. -/
def UnknownScalar (field : ByteArray) : Prop :=
  ∃ (tag : Nat) (value : List UInt8),
    (tag / 8 ≠ 0 ∧ tag / 8 < 2 ^ 29 ∧ tag / 8 ≠ 1 ∧ tag / 8 ≠ 2 ∧ tag / 8 ≠ 4 ∧
      tag % 8 ≠ 3) ∧ ∀ rest : List UInt8,
      payloadVarint (field.data.toList ++ rest) = .ok (tag, value ++ rest) ∧
      skipPayloadScalar (tag % 8) (value ++ rest) = .ok rest

private theorem sample_scalar (field : ByteArray) (known : field ∈ unknownFields) :
    UnknownScalar field := by
  simp only [unknownFields, List.mem_cons, List.not_mem_nil, or_false] at known
  rcases known with rfl | rfl | rfl | rfl
  · exact ⟨0x78, [0x96, 1], by decide, fun _ => ⟨rfl, rfl⟩⟩
  · exact ⟨0x79, [1, 2, 3, 4, 5, 6, 7, 8], by decide, fun _ => ⟨rfl, rfl⟩⟩
  · exact ⟨0x7a, [3, 1, 2, 3], by decide, fun _ => ⟨rfl, rfl⟩⟩
  · exact ⟨0x7d, [1, 2, 3, 4], by decide, fun _ => ⟨rfl, rfl⟩⟩

private theorem unknown_nonempty (field : ByteArray) (unknown : UnknownScalar field) :
    field.data.toList ≠ [] := by
  obtain ⟨tag, v, _, read⟩ := unknown
  have ht := (read []).1
  intro empty
  rw [empty] at ht
  contradiction

private theorem skip_unknown (field : ByteArray) (unknown : UnknownScalar field)
    (fuel : Nat) (rest : List UInt8) (p : Payload) :
    decodePayload.go (fuel + 1) (field.data.toList ++ rest) p = decodePayload.go fuel rest p := by
  have nonempty := unknown_nonempty field unknown
  obtain ⟨tag, v, ⟨h0, hlt, h1, h2, h4, h3⟩, read⟩ := unknown
  obtain ⟨ht, hv⟩ := read rest
  have large := Nat.not_le.mpr hlt
  cases h : field.data.toList with
  | nil => exact False.elim (nonempty h)
  | cons b bs =>
    rw [h] at ht
    rw [List.cons_append] at ht ⊢
    rw [decodePayload.go.eq_3, ht]
    simp only [Bind.bind, Except.bind, h0, large, h1, h2, h4, h3,
      or_self, and_false, ite_false, hv]

/-- An unknown scalar at any boundary of the three known fields preserves decoding. -/
theorem decode_inserted (p : Payload) (field bytes : ByteArray)
    (unknown : UnknownScalar field) (pos : bytes ∈ fieldInsertions p field) (fits : bytes.size ≤ 65535) :
    decodePayload bytes = .ok p := by
  have skipped := skip_unknown field unknown
  have nonempty : 0 < field.size := by
    simpa using List.length_pos_iff.mpr (unknown_nonempty field unknown)
  rcases p with ⟨k, s, _ | e⟩
  · simp [fieldInsertions] at pos
  have hk := field_size 0x0a k
  have hs := field_size 0x12 s
  have he := field_size 0x22 e
  unfold decodePayload
  rw [ite_eq_left fits]
  have bounds : k.size ≤ 65535 ∧ s.size ≤ 65535 ∧ e.size ≤ 65535 ∧ 4 ≤ bytes.size := by
    simp only [fieldInsertions, List.mem_cons, List.not_mem_nil, or_false] at pos
    rcases pos with rfl | rfl | rfl | rfl <;>
      simp only [ByteArray.size_append] at fits ⊢ <;> omega
  obtain ⟨n, hn⟩ := Nat.exists_eq_add_of_le bounds.2.2.2
  rw [hn, Nat.add_comm, ← List.append_nil bytes.data.toList]
  simp only [fieldInsertions, List.mem_cons, List.not_mem_nil, or_false] at pos
  rcases pos with rfl | rfl | rfl | rfl <;>
    simp only [ByteArray.data_append, Array.toList_append, List.append_assoc, skipped,
      read_key, read_signature, read_extension,
      bounds.1, bounds.2.1, bounds.2.2.1, decodePayload.go.eq_1,
      Option.getD_none, ByteArray.empty_append]

/-- Each of the four wire fixtures in all four positions preserves every known field. -/
theorem decode_unknown_payload (p : Payload) (bytes : ByteArray)
    (allowed : bytes ∈ unknownPayloads p) (fits : bytes.size ≤ 65535) :
    decodePayload bytes = .ok p := by
  obtain ⟨field, known, pos⟩ := List.mem_flatMap.mp allowed
  exact decode_inserted p field bytes (sample_scalar field known) pos fits

/-- The non-group field can neither change a successful result nor turn a failed
authentication into a success. Both calls use the same static key. -/
theorem authenticate_inserted (staticKey : Key) (p : Payload) (original field bytes : ByteArray)
    (encoded : encodePayload p = .ok original) (unknown : UnknownScalar field)
    (pos : bytes ∈ fieldInsertions p field) (fits : bytes.size ≤ 65535) :
    authenticatePayload staticKey bytes = authenticatePayload staticKey original := by
  obtain ⟨order, size⟩ := encode_payload_order p original encoded
  unfold authenticatePayload
  rw [decode_inserted p field bytes unknown pos fits, decode_payload_order p original order size]

/-- At the same static key the inserted field leaves the full authentication result unchanged. -/
theorem authenticate_unknown_payload (staticKey : Key) (p : Payload) (original bytes : ByteArray)
    (encoded : encodePayload p = .ok original) (allowed : bytes ∈ unknownPayloads p)
    (fits : bytes.size ≤ 65535) :
    authenticatePayload staticKey bytes = authenticatePayload staticKey original := by
  obtain ⟨field, known, pos⟩ := List.mem_flatMap.mp allowed
  exact authenticate_inserted staticKey p original field bytes encoded (sample_scalar field known) pos fits

end Conformance
