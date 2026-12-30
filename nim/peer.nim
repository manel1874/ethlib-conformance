import std/[json, os, posix, strutils]
import chronos, chronicles
import stew/byteutils
import libp2p/[crypto/crypto, crypto/secp, peerid, stream/connection,
               protocols/secure/noise, protocols/secure/secure]

# This subprocess has one connection. Only binary Noise frames use the two pipes.
type Pipes = ref object of Connection

method readOnce(
    conn: Pipes, buf: pointer, size: int
): Future[int] {.async: (raises: [CancelledError, LPStreamError]).} =
  let n = posix.read(STDIN_FILENO, buf, size)
  if n == 0:
    raise newLPStreamEOFError()
  if n < 0:
    raise newException(LPStreamError, "stdin read failed")
  return n

method write(
    conn: Pipes, data: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError, LPStreamError]).} =
  var written = 0
  while written < data.len:
    let n = posix.write(STDOUT_FILENO, addr data[written], data.len - written)
    if n <= 0:
      raise newException(LPStreamError, "stdout write failed")
    written += n

proc main() {.async.} =
  if paramCount() != 2 or paramStr(1) notin ["initiator", "responder"]:
    raise newException(ValueError, "usage: nim-peer <initiator|responder> <remote-peer-id>")
  let
    initiator = paramStr(1) == "initiator"
    expected = PeerId.init(paramStr(2)).get()
    rng = newRng()
  if rng.isNil:
    raise newException(IOError, "could not initialize libp2p randomness")

  # Only the public test identity is fixed. Noise.new generates fresh Noise keys.
  var secret: array[32, byte]
  secret[31] = 2
  let
    identity = PrivateKey.init(SkPrivateKey.init(secret).get())
    local = PeerId.init(identity).get()
    noise = Noise.new(rng, identity, outgoing = initiator)
    pipe = Pipes(dir: if initiator: Direction.Out else: Direction.In)
  pipe.initStream()
  let conn = await noise.secure(pipe, Opt.some(expected))
  try:
    if conn.peerId != expected:
      raise newException(ValueError, "unexpected authenticated peer")
    var octets = newSeq[byte](256)
    for i in 0 ..< octets.len:
      octets[i] = byte(i)
    for plain in [toBytes("ethlib"), octets, toBytes(repeat("noise-xx", 512))]:
      var received = newSeq[byte](plain.len)
      await conn.readExactly(addr received[0], received.len)
      if received != plain:
        raise newException(ValueError, "echo payload differs for " & $plain.len & " bytes")
      await conn.write(received)
    stderr.writeLine $(%*{"local_peer": $local, "remote_peer": $conn.peerId})
  finally:
    await conn.close()

waitFor main()
