defmodule Peer do
  alias Libp2p.{Identity, Noise, PeerId}
  alias Libp2p.Crypto.Secp256k1

  def main(["initiator", expected, "--control"]), do: run("initiator", expected, true)

  def main([role, expected]) when role in ["initiator", "responder"],
    do: run(role, expected, false)

  defp run(role, expected, control) do
    :ok = :io.setopts(:standard_io, [:binary, encoding: :latin1])
    identity = fixture_identity(if(control, do: 1, else: 2))
    {state, tx, rx} = handshake(role, identity)
    {:secp256k1, pubkey} = state.remote_identity_key
    remote = pubkey |> PeerId.from_secp256k1_pubkey_compressed() |> PeerId.to_base58()
    if remote != expected, do: raise("authenticated #{remote}, expected #{expected}")

    messages = [
      "ethlib",
      :binary.list_to_bin(Enum.to_list(0..255)),
      :binary.copy("noise-xx", 512)
    ]

    Enum.reduce(messages, {tx, rx}, &exchange(&1, &2, control))

    report = %{
      local_peer: PeerId.to_base58(identity.peer_id),
      remote_peer: remote,
      handshake_hash: Base.encode16(state.h, case: :lower)
    }

    IO.puts(:stderr, JSON.encode!(report))
  end

  # Only the public fixture's signing key is fixed. Noise.new/2 generates the static key.
  defp fixture_identity(scalar) do
    priv = <<scalar::256>>
    {pub, _} = :crypto.generate_key(:ecdh, :secp256k1, priv)
    compressed = Secp256k1.compress_pubkey(pub)

    %Identity{
      privkey: priv,
      pubkey_uncompressed: pub,
      pubkey_compressed: compressed,
      peer_id: PeerId.from_secp256k1_pubkey_compressed(compressed)
    }
  end

  defp handshake("initiator", identity) do
    {msg1, state} = Noise.initiator_msg1(Noise.new(:initiator, identity))
    write_frame(msg1)
    {msg3, state, {tx, rx}} = Noise.initiator_msg3(state, read_frame())
    write_frame(msg3)
    {state, tx, rx}
  end

  defp handshake("responder", identity) do
    {msg2, state} = Noise.responder_msg2(Noise.new(:responder, identity), read_frame())
    write_frame(msg2)
    {state, {rx, tx}} = Noise.responder_finish(state, read_frame())
    {state, tx, rx}
  end

  defp exchange(expected, {tx, rx}, control) do
    tx = if control, do: encrypt_and_send(tx, expected), else: tx
    {plain, rx} = Noise.transport_decrypt(rx, read_frame())
    if plain != expected, do: raise("plaintext differs for #{byte_size(expected)} bytes")
    tx = if control, do: tx, else: encrypt_and_send(tx, plain)
    {tx, rx}
  end

  defp encrypt_and_send(tx, plain) do
    {ciphertext, tx} = Noise.transport_encrypt(tx, plain)
    write_frame(ciphertext)
    tx
  end

  defp read_frame do
    <<size::16>> = IO.binread(:stdio, 2)
    <<message::binary-size(size)>> = IO.binread(:stdio, size)
    message
  end

  defp write_frame(message), do: :ok = IO.binwrite(:stdio, Noise.frame(message))
end
