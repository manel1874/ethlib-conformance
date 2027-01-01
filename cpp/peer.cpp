#include <fmt/ranges.h>

#include <charconv>
#include <iostream>
#include <libp2p/basic/read.hpp>
#include <libp2p/basic/write.hpp>
#include <libp2p/crypto/crypto_provider/crypto_provider_impl.hpp>
#include <libp2p/crypto/ecdsa_provider/ecdsa_provider_impl.hpp>
#include <libp2p/crypto/ed25519_provider/ed25519_provider_impl.hpp>
#include <libp2p/crypto/hmac_provider/hmac_provider_impl.hpp>
#include <libp2p/crypto/key_marshaller/key_marshaller_impl.hpp>
#include <libp2p/crypto/key_validator/key_validator_impl.hpp>
#include <libp2p/crypto/random_generator/boost_generator.hpp>
#include <libp2p/crypto/rsa_provider/rsa_provider_impl.hpp>
#include <libp2p/crypto/secp256k1_provider/secp256k1_provider_impl.hpp>
#include <libp2p/security/noise/handshake.hpp>
#include <libp2p/security/noise/handshake_message_marshaller_impl.hpp>
#include <numeric>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using namespace libp2p;
using namespace libp2p::security::noise;

// The runner owns both pipes. cpp-libp2p handles framing and encryption.
class Pipe final : public connection::LayerConnection {
 public:
  explicit Pipe(bool initiator) : initiator_(initiator) {}

  bool isInitiator() const override { return initiator_; }
  bool isClosed() const override { return closed_; }
  outcome::result<void> close() override {
    closed_ = true;
    return outcome::success();
  }

  outcome::result<multi::Multiaddress> localMultiaddr() override {
    return std::errc::operation_not_supported;
  }
  outcome::result<multi::Multiaddress> remoteMultiaddr() override {
    return std::errc::operation_not_supported;
  }

  void readSome(BytesOut out, ReadCallbackFunc cb) override {
    if (!std::cin.read(reinterpret_cast<char *>(out.data()), out.size()))
      return cb(std::errc::broken_pipe);
    cb(out.size());
  }

  void writeSome(BytesIn in, WriteCallbackFunc cb) override {
    if (!std::cout.write(reinterpret_cast<const char *>(in.data()), in.size())
             .flush())
      return cb(std::errc::broken_pipe);
    cb(in.size());
  }

  void deferReadCallback(outcome::result<size_t> result,
                         ReadCallbackFunc cb) override {
    cb(result);
  }
  void deferWriteCallback(std::error_code error,
                          WriteCallbackFunc cb) override {
    if (error) cb(error);
  }

 private:
  bool initiator_;
  bool closed_ = false;
};

void checkEchoes(const std::shared_ptr<connection::SecureConnection> &stream,
                 bool control, const std::vector<size_t> &sizes) {
  auto check = [](outcome::result<void> result) { result.value(); };
  auto echo = [&](const Bytes &expected) {
    if (control) libp2p::write(stream, expected, check);
    Bytes received(expected.size());
    libp2p::read(stream, received, check);
    if (received != expected) throw std::runtime_error("plaintext mismatch");
    if (!control) libp2p::write(stream, received, check);
  };
  if (!sizes.empty()) {
    for (size_t n : sizes) {
      Bytes payload(n);
      for (size_t i = 0; i < n; ++i) payload[i] = (i + n) % 251;
      echo(payload);
    }
    return;
  }
  Bytes octets(256);
  std::iota(octets.begin(), octets.end(), 0);
  Bytes large;
  constexpr std::string_view word = "noise-xx";
  for (int i = 0; i < 512; ++i)
    large.insert(large.end(), word.begin(), word.end());

  echo(Bytes{'e', 't', 'h', 'l', 'i', 'b'});
  echo(octets);
  echo(large);
}

void run(bool initiator, const peer::PeerId &expected, bool control,
         const std::vector<size_t> &sizes) {
  log::setLoggingSystem(std::make_shared<soralog::LoggingSystem>());
  auto rng = std::make_shared<crypto::random::BoostRandomGenerator>();
  auto provider = std::make_shared<crypto::CryptoProviderImpl>(
      rng, std::make_shared<crypto::ed25519::Ed25519ProviderImpl>(),
      std::make_shared<crypto::rsa::RsaProviderImpl>(),
      std::make_shared<crypto::ecdsa::EcdsaProviderImpl>(),
      std::make_shared<crypto::secp256k1::Secp256k1ProviderImpl>(rng),
      std::make_shared<crypto::hmac::HmacProviderImpl>());
  auto keys = std::make_shared<crypto::marshaller::KeyMarshallerImpl>(
      std::make_shared<crypto::validator::KeyValidatorImpl>(provider));

  // Only the fixture identity is fixed. Handshake generates fresh Noise keys.
  crypto::PrivateKey secret{{crypto::Key::Type::Secp256k1, Bytes(32)}};
  secret.data.back() = control ? 1 : 2;
  crypto::KeyPair identity{provider->derivePublicKey(secret).value(), secret};
  std::shared_ptr<connection::SecureConnection> stream;
  auto handshake = std::make_shared<Handshake>(
      provider, std::make_unique<HandshakeMessageMarshallerImpl>(keys),
      identity, std::make_shared<Pipe>(initiator), initiator,
      boost::make_optional(initiator, expected),
      [&](auto result) { stream = result.value(); }, keys);
  handshake->connect();
  if (!stream) throw std::runtime_error("incomplete handshake");
  auto remote = stream->remotePeer().value();
  if (remote != expected) throw std::runtime_error("unexpected peer ID");
  auto digest = handshake->channelBinding().value();
  checkEchoes(stream, control, sizes);
  std::cerr << R"({"local_peer":")" << stream->localPeer().value().toBase58()
            << R"(","remote_peer":")" << remote.toBase58()
            << R"(","handshake_hash":")"
            << fmt::format("{:02x}", fmt::join(digest, ""))
            << R"(","handshake_hashes":[)";
  for (size_t i = 0; i < handshake->checkpoints.size(); ++i) {
    if (i) std::cerr << ',';
    std::cerr << fmt::format("\"{:02x}\"", fmt::join(handshake->checkpoints[i], ""));
  }
  std::cerr << "]}\n";
}
}  // namespace

int main(int argc, char **argv) try {
  bool control = argc == 4 && std::string_view(argv[3]) == "--control";
  bool transport = argc > 4 && std::string_view(argv[3]) == "--transport";
  if (argc != 3 && !control && !transport)
    throw std::runtime_error("expected role, peer ID and optional --control or --transport SIZE ...");
  std::vector<size_t> sizes;
  for (int i = 4; i < argc; ++i) {
    std::string_view arg(argv[i]);
    size_t n;
    auto [end, error] = std::from_chars(arg.begin(), arg.end(), n);
    if (error != std::errc{} || end != arg.end() || n == 0 || n > 131039)
      throw std::runtime_error("expected transport size in 1..131039");
    sizes.push_back(n);
  }
  const std::string_view role(argv[1]);
  if (role != "initiator" && (role != "responder" || control))
    throw std::runtime_error("invalid role");
  run(role == "initiator", libp2p::peer::PeerId::fromBase58(argv[2]).value(),
      control, sizes);
  return 0;
} catch (const std::exception &error) {
  std::cerr << error.what() << '\n';
  return 1;
}
