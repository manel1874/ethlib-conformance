cmake_minimum_required(VERSION 3.22)
project(c_peer C)
# Build only Noise and its peer ID dependencies. The full tree also pulls in QUIC.
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
set(BUILD_TESTING OFF CACHE BOOL "")
set(BUILD_SHARED_LIBS OFF CACHE BOOL "")
set(USE_LIBSODIUM OFF CACHE BOOL "")
set(USE_OPENSSL OFF CACHE BOOL "")
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "")
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "")
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "")
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "")
find_package(Threads REQUIRED)
set(ext upstream/external)
add_subdirectory(${ext}/secp256k1 EXCLUDE_FROM_ALL)
add_subdirectory(${ext}/libtommath EXCLUDE_FROM_ALL)
set(WITH_LTM OFF CACHE BOOL "Use the bundled target directly" FORCE)
add_subdirectory(${ext}/libtomcrypt EXCLUDE_FROM_ALL)
# Mirror the name mapping in libp2p/crypto/ltc_compat.h to avoid libeddsa collisions.
target_compile_definitions(libtomcrypt PUBLIC USE_LTM LTM_DESC)
target_link_libraries(libtomcrypt PUBLIC libtommath)
foreach(symbol ed25519_export ed25519_import ed25519_import_pkcs8 ed25519_import_raw
        ed25519_import_x509 ed25519_make_key ed25519_sign ed25519_verify
        ed25519ctx_verify ed25519ph_verify x25519_export x25519_import
        x25519_import_pkcs8 x25519_import_raw x25519_import_x509 x25519_make_key
        x25519_shared_secret)
    target_compile_definitions(libtomcrypt PRIVATE ${symbol}=ltc_${symbol})
endforeach()
add_subdirectory(${ext}/noise-c EXCLUDE_FROM_ALL)
add_subdirectory(${ext}/libeddsa EXCLUDE_FROM_ALL)
set(src upstream/src)
file(GLOB peer_sources ${src}/peer_id/*.c ${src}/multiformats/multibase/encoding/*.c)
add_executable(c-peer peer.c ${peer_sources}
    ${src}/protocol/noise/protocol_noise.c
    ${src}/protocol/noise/protocol_noise_conn.c
    ${src}/protocol/noise/protocol_noise_extensions.c
    ${src}/util/log.c
    ${src}/multiformats/unsigned_varint/unsigned_varint.c
    ${src}/multiformats/multihash/multihash.c
    ${src}/multiformats/multicodec/multicodec.c
    ${src}/multiformats/multicodec/multicodec_table.c
    ${src}/multiformats/multibase/multibase.c
    ${ext}/wjcryptlib/lib/WjCryptLib_Sha256.c
    ${ext}/wjcryptlib/lib/WjCryptLib_Sha512.c
    ${ext}/sha3/sha3.c)
target_include_directories(c-peer PRIVATE upstream/include upstream/include/protocol/tcp
    ${ext}/sha3 ${ext}/wjcryptlib/lib)
target_link_libraries(c-peer PRIVATE noiseprotocol libtomcrypt eddsa-static secp256k1 Threads::Threads)
# Redirect only the libp2p caller. The wrappers in peer.c call the original noise-c functions.
set_source_files_properties(upstream/src/protocol/noise/protocol_noise.c PROPERTIES
    COMPILE_DEFINITIONS "noise_handshakestate_write_message=observe_write;noise_handshakestate_read_message=observe_read")
# Namespace internal noise-c symbols that overlap with libeddsa and sha3.
target_compile_definitions(noiseprotocol PRIVATE ed25519_sign=noisec_ed25519_sign
    shake128_absorb=noisec_shake128_absorb)
