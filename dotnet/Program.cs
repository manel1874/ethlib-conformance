using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Nethermind.Libp2p.Core;
using Nethermind.Libp2p.Core.Dto;
using Nethermind.Libp2p.Core.Extensions;
using Nethermind.Libp2p.Protocols;
using NSubstitute;

bool control = args is ["initiator", _, "--control"];
bool transport = args is ["initiator" or "responder", _, "--transport", _, ..];
if (!control && !transport && args is not ["initiator" or "responder", _])
{
    Console.Error.WriteLine("usage: dotnet-peer <initiator|responder> <expected-remote-peer-id> [--control | --transport SIZE ...]");
    return 2;
}

try
{
    int[] sizes = transport ? args[3..].Select(arg =>
        int.TryParse(arg, System.Globalization.NumberStyles.None, null, out int n) && n is >= 1 and <= 131039
            ? n : throw new ArgumentException("expected transport size in 1..131039")).ToArray() : [];

    // Only the public fixture identity is fixed. NoiseProtocol generates its own Noise keys.
    byte[] secret = new byte[32];
    secret[^1] = control ? (byte)1 : (byte)2;
    Identity identity = new(secret, KeyType.Secp256K1);
    State state = new() { RemoteAddress = $"/ip4/127.0.0.1/tcp/0/p2p/{args[1]}" };
    Channel wire = new();
    Channel clear = new();

    // Supply the connection metadata and the next channel as in upstream's protocol tests.
    IConnectionContext context = Substitute.For<IConnectionContext>();
    context.Peer.Identity.Returns(identity);
    context.State.Returns(state);
    context.Upgrade(Arg.Any<UpgradeOptions?>()).Returns(clear);

    List<string> hashes = [];
    NoiseProtocol.Observe = (handshake, final) =>
    {
        // Noise.NET returns HandshakeHash at Split. Before that, snapshot the running h.
        const System.Reflection.BindingFlags flags =
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
        if (final is null)
        {
            object state = handshake.GetType().GetField("state", flags)?.GetValue(handshake)
                ?? throw new InvalidDataException("missing Noise.NET symmetric state");
            final = state.GetType().GetField("h", flags)?.GetValue(state) as byte[];
        }
        if (final is not { Length: 32 })
            throw new InvalidDataException("missing Noise.NET transcript hash");
        hashes.Add(Convert.ToHexStringLower(final));
    };
    NoiseProtocol noise = new();
    bool initiator = args[0] == "initiator";
    Task protocol = initiator
        ? noise.DialAsync(wire, context)
        : noise.ListenAsync(wire, context);
    Task exchange = Exchange(wire.Reverse.AsStream(), clear.Reverse, initiator, control, sizes);

    // Report handshake errors even if no plaintext channel was opened.
    await AwaitBoth(protocol, exchange);

    PeerId remote = new(state.RemotePublicKey ?? throw new InvalidDataException("missing remote key"));
    if (remote.ToString() != args[1])
        throw new InvalidDataException($"unexpected peer {remote}");
    if (hashes.Count != 3)
        throw new InvalidDataException($"expected three Noise checkpoints, observed {hashes.Count}");
    Console.Error.WriteLine(JsonSerializer.Serialize(new
    {
        local_peer = identity.PeerId.ToString(),
        remote_peer = remote.ToString(),
        handshake_hash = hashes[2],
        handshake_hashes = hashes
    }));
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"{error.GetType().Name}: {error.Message}");
    return 1;
}

// Either task can be waiting on the other for data. Propagate a failure immediately,
// including EOF on the wire while a plaintext read is still pending.
static async Task AwaitBoth(Task left, Task right)
{
    Task first = await Task.WhenAny(left, right);
    await first;
    await Task.WhenAll(left, right);
}

// Copy the entire frame, including its original length prefix, without decoding Noise.
static async Task<int> Relay(Stream input, Stream output)
{
    byte[] prefix = new byte[2];
    await input.ReadExactlyAsync(prefix);
    byte[] frame = new byte[2 + BinaryPrimitives.ReadUInt16BigEndian(prefix)];
    prefix.CopyTo(frame, 0);
    await input.ReadExactlyAsync(frame.AsMemory(2));
    await output.WriteAsync(frame);
    return frame.Length - 2;
}

// Let NoiseProtocol choose record sizes. Each ciphertext includes a 16-byte tag.
static async Task RelayPayload(Stream input, Stream output, int remaining)
{
    while (remaining > 0)
    {
        int length = await Relay(input, output) - 16;
        if (length <= 0 || length > remaining)
            throw new InvalidDataException("unexpected transport record length");
        remaining -= length;
    }
}

static async Task Exchange(Stream wire, IChannel channel, bool initiator, bool control, int[] sizes)
{
    Stream input = Console.OpenStandardInput();
    Stream output = Console.OpenStandardOutput();
    for (int message = 1; message <= 3; message++)
    {
        if (initiator == (message != 2))
            await Relay(wire, output);
        else
            await Relay(input, wire);
    }

    Stream stream = channel.AsStream();
    IEnumerable<byte[]> rounds = sizes.Length > 0
        ? sizes.Select(n => Enumerable.Range(0, n).Select(i => (byte)((i + n) % 251)).ToArray())
        :
    [
        "ethlib"u8.ToArray(),
        Enumerable.Range(0, 256).Select(i => (byte)i).ToArray(),
        Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("noise-xx", 512)))
    ];
    foreach (byte[] want in rounds)
    {
        if (control)
        {
            await AwaitBoth(stream.WriteAsync(want).AsTask(), RelayPayload(wire, output, want.Length));
        }
        byte[] got = new byte[want.Length];
        await AwaitBoth(stream.ReadExactlyAsync(got).AsTask(), RelayPayload(input, wire, got.Length));
        if (!got.AsSpan().SequenceEqual(want))
            throw new InvalidDataException($"plaintext mismatch for {want.Length} bytes");
        if (!control)
        {
            await AwaitBoth(stream.WriteAsync(got).AsTask(), RelayPayload(wire, output, got.Length));
        }
    }
    await channel.WriteEofAsync();
}
