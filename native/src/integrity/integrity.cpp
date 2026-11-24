#include "noc/integrity.hpp"
#include "noc/bridge_state.hpp"

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include "noc_integrity.h"

#include <cstring>
#include <vector>

namespace noc::detail {
namespace {

struct ScopedAlgHandle {
    BCRYPT_ALG_HANDLE handle{nullptr};
    ~ScopedAlgHandle() {
        if (handle != nullptr) BCryptCloseAlgorithmProvider(handle, 0);
    }
};

struct ScopedHashHandle {
    BCRYPT_HASH_HANDLE handle{nullptr};
    ~ScopedHashHandle() {
        if (handle != nullptr) BCryptDestroyHash(handle);
    }
};

bool digest_matches(JNIEnv* jni, jbyteArray bytes, const unsigned char expected[32]) {
    if (jni == nullptr || bytes == nullptr) return false;
    const jsize size = jni->GetArrayLength(bytes);
    if (size < 0) return false;
    std::vector<unsigned char> buffer(static_cast<size_t>(size));
    if (size > 0) jni->GetByteArrayRegion(bytes, 0, size, reinterpret_cast<jbyte*>(buffer.data()));
    if (jni->ExceptionCheck()) return false;
    unsigned char digest[32]{};
    ScopedAlgHandle alg;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&alg.handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    ULONG object_size = 0, returned = 0;
    if (status >= 0) status = BCryptGetProperty(alg.handle, BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size), &returned, 0);
    if (status < 0) return false;
    std::vector<unsigned char> object(object_size);
    ScopedHashHandle hash;
    status = BCryptCreateHash(alg.handle, &hash.handle, object.data(), object_size, nullptr, 0, 0);
    if (status >= 0) status = BCryptHashData(hash.handle, buffer.data(), static_cast<ULONG>(buffer.size()), 0);
    if (status >= 0) status = BCryptFinishHash(hash.handle, digest, sizeof(digest), 0);
    return status >= 0 && std::memcmp(digest, expected, sizeof(digest)) == 0;
}

}  // namespace

bool verify_kernel_digest(JNIEnv* jni, jbyteArray bytes) {
    try {
        return digest_matches(jni, bytes, noc_kernel_sha);
    } catch (...) {
        return false;
    }
}

jint JNICALL verify_payload(JNIEnv* jni, jclass, jbyteArray game) {
    bool verified = false;
    try {
        verified = digest_matches(jni, game, noc_game_sha);
    } catch (...) {
        verified = false;
    }
    payload_digest_verified.store(verified);
    return verified ? 3 : 0;
}

}  // namespace noc::detail
