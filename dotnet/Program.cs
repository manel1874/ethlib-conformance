using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Nethermind.Libp2p.Core;
using Nethermind.Libp2p.Core.Dto;
using Nethermind.Libp2p.Core.Extensions;
using Nethermind.Libp2p.Protocols;
using NSubstitute;

bool control = args is ["initiator", _, "--control"];
if (!control && args is not ["initiator" or "responder", _])
{
    Console.Error.WriteLine("usage: dotnet-peer <initiator|responder> <expected-remote-peer-id> [--control]");
    return 2;
}

try
{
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

    NoiseProtocol noise = new();
    bool initiator = args[0] == "initiator";
    Task protocol = initiator
        ? noise.DialAsync(wire, context)
        : noise.ListenAsync(wire, context);
    Task exchange = Exchange(wire.Reverse.AsStream(), clear.Reverse, initiator, control);

    // Report handshake errors even if no plaintext channel was opened.
    Task first = await Task.WhenAny(protocol, exchange);
    await first;
    await Task.WhenAll(protocol, exchange);

    PeerId remote = new(state.RemotePublicKey ?? throw new InvalidDataException("missing remote key"));
    if (remote.ToString() != args[1])
        throw new InvalidDataException($"unexpected peer {remote}");
    Console.Error.WriteLine(JsonSerializer.Serialize(new
    {
        local_peer = identity.PeerId.ToString(),
        remote_peer = remote.ToString()
    }));
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"{error.GetType().Name}: {error.Message}");
    return 1;
}

// Copy the entire frame, including its original length prefix, without decoding Noise.
static async Task Relay(Stream input, Stream output)
{
    byte[] prefix = new byte[2];
    await input.ReadExactlyAsync(prefix);
    byte[] frame = new byte[2 + BinaryPrimitives.ReadUInt16BigEndian(prefix)];
    prefix.CopyTo(frame, 0);
    await input.ReadExactlyAsync(frame.AsMemory(2));
    await output.WriteAsync(frame);
}

static async Task Exchange(Stream wire, IChannel channel, bool initiator, bool control)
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
    byte[][] rounds =
    [
        "ethlib"u8.ToArray(),
        Enumerable.Range(0, 256).Select(i => (byte)i).ToArray(),
        Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("noise-xx", 512)))
    ];
    foreach (byte[] want in rounds)
    {
        if (control)
        {
            await stream.WriteAsync(want);
            await Relay(wire, output);
        }
        await Relay(input, wire);
        byte[] got = new byte[want.Length];
        await stream.ReadExactlyAsync(got);
        if (!got.AsSpan().SequenceEqual(want))
            throw new InvalidDataException($"plaintext mismatch for {want.Length} bytes");
        if (!control)
        {
            await stream.WriteAsync(got);
            await Relay(wire, output);
        }
    }
    await channel.WriteEofAsync();
}
