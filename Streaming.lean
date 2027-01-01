import Transport

open EthLib.Base EthLib.Networking.Noise

namespace Conformance

/-- An incremental decoder for the two-byte unsigned length in noise-libp2p "Wire Format".
Store completed bodies and the current body in reverse order. In `body`, `afterNext` counts
bytes still needed after the next byte. Thus a body awaiting its last byte has count zero. -/
inductive FrameStream where
  | boundary (doneRev : List ByteArray)
  | prefix (doneRev : List ByteArray) (high : UInt8)
  | body (doneRev : List ByteArray) (bytesRev : List UInt8) (afterNext : Nat)

/-- Emit the body as soon as its last byte arrives. A zero length emits at the prefix. -/
private def remaining (doneRev : List ByteArray) (bytesRev : List UInt8) : Nat → FrameStream
  | 0 => .boundary (⟨bytesRev.reverse.toArray⟩ :: doneRev)
  | n + 1 => .body doneRev bytesRev n

private def consumeByte : FrameStream → UInt8 → FrameStream
  | .boundary doneRev, high => .prefix doneRev high
  | .prefix doneRev high, low => remaining doneRev [] (bytesToNat [high, low])
  | .body doneRev bytesRev n, b => remaining doneRev (b :: bytesRev) n

/-- Feed one chunk without assuming that either end falls on a frame boundary. -/
def FrameStream.feed (s : FrameStream) (chunk : ByteArray) : FrameStream :=
  chunk.data.toList.foldl consumeByte s

/-- Return the ordered bodies only if the stream ends at a frame boundary. -/
def decodeStream (chunks : List ByteArray) : Option (List ByteArray) :=
  match chunks.foldl FrameStream.feed (.boundary []) with
  | .boundary doneRev => some doneRev.reverse
  | _ => none

/-- A new partition of the same bytes preserves all state, including any partial frame. -/
theorem stream_partition (s : FrameStream) (xs ys : List ByteArray)
    (same : xs.flatMap (·.data.toList) = ys.flatMap (·.data.toList)) :
    xs.foldl FrameStream.feed s = ys.foldl FrameStream.feed s := by
  simpa only [List.foldl_flatMap] using!
    congrArg (List.foldl consumeByte s) same

private theorem consume_remaining (doneRev : List ByteArray) (bytesRev rest : List UInt8) :
    rest.foldl consumeByte (remaining doneRev bytesRev rest.length) =
      .boundary (⟨(bytesRev.reverse ++ rest).toArray⟩ :: doneRev) := by
  induction rest generalizing bytesRev with
  | nil => simp [remaining]
  | cons b rest ih =>
    rw [List.foldl_cons, List.length_cons]
    change rest.foldl consumeByte (remaining doneRev (b :: bytesRev) rest.length) = _
    rw [ih, List.reverse_cons, List.append_assoc]
    rfl

private theorem consume_prefix (doneRev : List ByteArray) (header : List UInt8)
    (two : header.length = 2) :
    header.foldl consumeByte (.boundary doneRev) = remaining doneRev [] (bytesToNat header) := by
  match header with
  | [_, _] => rfl
  | [] | [_] | _ :: _ :: _ :: _ => simp at two

/-- One successful EthLib encoding contributes exactly one body and leaves no pending byte. -/
theorem feed_frame (doneRev : List ByteArray) (body wire : ByteArray)
    (encoded : frame body = .ok wire) :
    FrameStream.feed (.boundary doneRev) wire = .boundary (body :: doneRev) := by
  have fits := (frame_size body wire encoded).1
  have lt : body.size < 256 ^ 2 := by omega
  unfold frame at encoded
  rw [ite_eq_left fits] at encoded
  cases encoded
  unfold FrameStream.feed
  rw [ByteArray.data_append, Array.toList_append, List.toList_toArray, List.foldl_append,
    consume_prefix doneRev _ (natToBytes_length 2 body.size), bytesToNat_natToBytes_of_lt lt]
  simpa using consume_remaining doneRev [] body.data.toList

private theorem feed_frames (doneRev bodies wires : List ByteArray)
    (encoded : bodies.mapM frame = .ok wires) :
    wires.foldl FrameStream.feed (.boundary doneRev) = .boundary (bodies.reverse ++ doneRev) := by
  induction bodies generalizing wires doneRev with
  | nil =>
    rw [List.mapM_nil] at encoded
    cases encoded
    rfl
  | cons b bs ih =>
    rw [List.mapM_cons] at encoded
    cases hb : frame b with
    | error e => simp [hb, Bind.bind, Except.bind] at encoded
    | ok w =>
      cases hbs : bs.mapM frame with
      | error e => simp [hb, hbs, Bind.bind, Except.bind] at encoded
      | ok ws =>
        simp only [hb, hbs, Bind.bind, Except.bind, Pure.pure, Except.pure] at encoded
        cases encoded
        rw [List.foldl_cons, feed_frame _ _ _ hb, ih _ _ hbs, List.reverse_cons, List.append_assoc]
        rfl

/-- Every partition of a sequence of EthLib frames yields exactly the original bodies in
order. This includes empty chunks, split length prefixes and multiple frames in one chunk. -/
theorem stream_roundtrip (bodies wires chunks : List ByteArray)
    (encoded : bodies.mapM frame = .ok wires)
    (same : chunks.flatMap (·.data.toList) = wires.flatMap (·.data.toList)) :
    decodeStream chunks = some bodies := by
  unfold decodeStream
  rw [stream_partition _ _ _ same, feed_frames _ _ _ encoded]
  simp

end Conformance
