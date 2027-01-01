cmake_minimum_required(VERSION 3.24)
project(noise_cpp LANGUAGES C CXX)
include(FetchContent)
set(BUILD_TESTING OFF CACHE BOOL "")
set(BUILD_SHARED_LIBS OFF CACHE BOOL "")
set(protobuf_BUILD_TESTS OFF CACHE BOOL "")
set(protobuf_WITH_ZLIB OFF CACHE BOOL "")
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "")
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "")
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "")
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "")

# Pull just the dependencies used by Noise, key marshalling and peer IDs.
function(source name url digest subdir)
    file(GLOB archive "${CMAKE_BINARY_DIR}/archives/${name}.tar.*")
    if(archive)
        set(url "${archive}")
    endif()
    FetchContent_Declare(${name} URL "${url}" URL_HASH "SHA256=${digest}"
        SOURCE_SUBDIR "${subdir}")
endfunction()
source(boost https://archives.boost.io/release/1.86.0/source/boost_1_86_0.tar.bz2
    1bed88e40401b2cb7a1f76d4bab499e352fa4d0c5f31c0dbae64e24d34d7513b skip)
source(qtils https://codeload.github.com/qdrvm/qtils/tar.gz/refs/tags/v0.1.1
    53b9083a27c033a2461dd23ff6007bdf8b79451373dd90f709377e8ea123330e skip)
source(secp https://codeload.github.com/qdrvm/libsecp256k1/tar.gz/4370b9c336f86457c0b7bb97cd1ac6a281d951fa
    cc0edba9281ca586e8b126c7f1286a77e4cc3f6fc8c64f60fccdc792b3bbea4c ".")
source(boringssl https://codeload.github.com/google/boringssl/tar.gz/refs/tags/0.20250114.0
    b8af61614f84e5a38d47ca0d84cc6728f652510b2bae81c65f528e426bb5c2ea ".")
source(protobuf https://codeload.github.com/protocolbuffers/protobuf/tar.gz/refs/tags/v3.19.4
    3bd7828aa5af4b13b99c191e8b1e884ebfa9ad371b0ce264605d347f135d2568 cmake)
source(fmt https://codeload.github.com/fmtlib/fmt/tar.gz/refs/tags/10.1.1
    78b8c0a72b1c35e4443a7e308df52498252d1cefc2b08c9a97bc9ee6cfe61f8b ".")
source(soralog https://codeload.github.com/qdrvm/soralog/tar.gz/refs/tags/v0.2.5
    8bf87aad3687eff4f400d41f75c56ff9c4a969c3ffad5d662b57efb05a4fbf28 skip)
FetchContent_MakeAvailable(boringssl secp protobuf fmt qtils soralog boost)

set(src "${CMAKE_CURRENT_SOURCE_DIR}/upstream/src")
set(gen "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${gen}")
foreach(proto crypto/protobuf/keys security/noise/protobuf/noise)
    add_custom_command(
        OUTPUT "${gen}/${proto}.pb.cc" "${gen}/${proto}.pb.h"
        COMMAND protoc -I "${src}" --cpp_out "${gen}" "${src}/${proto}.proto"
        DEPENDS protoc "${src}/${proto}.proto" VERBATIM)
    list(APPEND messages "${gen}/${proto}.pb.cc")
endforeach()

# The connection keeps HandshakeState private. Snapshot its channel binding
# in the build copy after each successful Noise message operation.
set(header libp2p/security/noise/handshake.hpp)
file(READ "upstream/include/${header}" original)
string(REPLACE "void connect();"
    "void connect();\n    auto channelBinding() const { return handshake_state_->channelBinding(); }\n    std::vector<Bytes> checkpoints;"
    instrumented "${original}")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${header}"
    CONTENT "${instrumented}" @ONLY)

set(noise "${src}/security/noise")
file(READ "${noise}/handshake.cpp" source_code)
string(REPLACE "write_result, handshake_state_->writeMessage({}, payload), cb);"
    "write_result, handshake_state_->writeMessage({}, payload), cb);\n    checkpoints.push_back(channelBinding().value());"
    source_code "${source_code}")
string(REPLACE "self->handshake_state_->readMessage({}, *buffer), cb);"
    "self->handshake_state_->readMessage({}, *buffer), cb);\n      self->checkpoints.push_back(self->channelBinding().value());"
    source_code "${source_code}")
# The callback's bad_address alone does not identify this comparison.
set(peer_check "if (initiator_ and remote_peer_id_ != remote_id) {")
string(FIND "${source_code}" "${peer_check}" peer_check_position)
if(peer_check_position LESS 0)
    message(FATAL_ERROR "Missing expected peer ID comparison in Noise handshake")
endif()
string(REPLACE "${peer_check}"
    "${peer_check}\n      std::cerr << \"EXPECTED_PEER_MISMATCH\" << std::endl;"
    source_code "${source_code}")
file(CONFIGURE OUTPUT "${gen}/handshake.cpp" CONTENT "#include <iostream>\n${source_code}" @ONLY)
set(logsrc "${soralog_SOURCE_DIR}/src")
set(keys "${src}/crypto")
file(GLOB primitives "${noise}/crypto/*.cpp")
add_executable(cpp-peer peer.cpp ${messages} ${primitives}
    ${gen}/handshake.cpp
    ${noise}/handshake_message_marshaller_impl.cpp
    ${noise}/insecure_rw.cpp
    ${noise}/noise_connection.cpp
    ${keys}/chachapoly/chachapoly_impl.cpp
    ${keys}/common_functions.cpp
    ${keys}/crypto_provider/crypto_provider_impl.cpp
    ${keys}/ecdsa_provider/ecdsa_provider_impl.cpp
    ${keys}/ed25519_provider/ed25519_provider_impl.cpp
    ${keys}/hmac_provider/hmac_provider_impl.cpp
    ${keys}/rsa_provider/rsa_provider_impl.cpp
    ${keys}/error.cpp
    ${keys}/hmac_provider/hmac_provider_ctr_impl.cpp
    ${keys}/key_marshaller/key_marshaller_impl.cpp
    ${keys}/key_validator/key_validator_impl.cpp
    ${keys}/random_generator/boost_generator.cpp
    ${keys}/secp256k1_provider/secp256k1_provider_impl.cpp
    ${keys}/sha/sha256.cpp
    ${keys}/x25519_provider/x25519_provider_impl.cpp
    ${src}/basic/varint_prefix_reader.cpp
    ${src}/common/byteutil.cpp
    ${src}/log/logger.cpp
    ${src}/multi/multibase_codec/codecs/base58.cpp
    ${src}/multi/multibase_codec/codecs/base_error.cpp
    ${src}/multi/multihash.cpp
    ${src}/multi/uvarint.cpp
    ${src}/peer/peer_id.cpp
    ${boost_SOURCE_DIR}/libs/random/src/random_device.cpp
    ${logsrc}/group.cpp ${logsrc}/logger.cpp ${logsrc}/logging_system.cpp
    ${logsrc}/impl/sink_to_nowhere.cpp)
target_compile_features(cpp-peer PRIVATE cxx_std_20)
target_include_directories(cpp-peer PRIVATE "${CMAKE_CURRENT_BINARY_DIR}"
    ${gen} upstream/include ${soralog_SOURCE_DIR}/include ${qtils_SOURCE_DIR}/src
    ${boost_SOURCE_DIR} ${boringssl_SOURCE_DIR}/include)
target_link_libraries(cpp-peer PRIVATE libprotobuf crypto fmt secp256k1)
