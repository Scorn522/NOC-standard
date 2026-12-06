#pragma once

#include <cstdint>
#include <jni.h>
#include <mutex>
#include <utility>
#include <windows.h>

namespace noc::detail {

namespace gref_detail {

struct MaskKey {
    std::uint64_t xor_mask{0};
    std::uint64_t add_salt{0};
};

inline std::uint64_t splitmix64(std::uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31U);
}

inline const MaskKey& mask_key() noexcept {
    static std::once_flag init_once;
    static MaskKey key{};
    std::call_once(init_once, []() noexcept {
        LARGE_INTEGER qpc{};
        QueryPerformanceCounter(&qpc);
        const std::uint64_t s1 = static_cast<std::uint64_t>(GetCurrentProcessId())
                ^ (static_cast<std::uint64_t>(GetCurrentThreadId()) << 32U)
                ^ static_cast<std::uint64_t>(qpc.QuadPart);
        const std::uint64_t s2 = reinterpret_cast<std::uintptr_t>(&key) ^ 0xA5A55A5AF00DFACEULL;
        std::uint64_t x = splitmix64(s1 ^ splitmix64(s2));
        std::uint64_t a = splitmix64(x ^ s2) | 1ULL;
        x &= ~1ULL;
        if (x == 0ULL) x = 0x5A17C0DEF00DBAADULL & ~1ULL;
        // Guarantee transform(0) = (0 ^ x) + a != 0 so 0 <-> 0 exact bijection holds.
        if ((x + a) == 0ULL) a ^= 0x0100000000000000ULL;
        key.xor_mask = x;
        key.add_salt = a;
    });
    return key;
}

}  // namespace gref_detail

/**
 * Stores a JNI GlobalRef encoded under a per-process randomized mask/salt so no cleartext
 * `jobject` slot pointer sits in native heap memory when idle.
 */
class MaskedGlobalRef {
public:
    constexpr MaskedGlobalRef() noexcept = default;
    MaskedGlobalRef(const MaskedGlobalRef&) = delete;
    MaskedGlobalRef& operator=(const MaskedGlobalRef&) = delete;

    MaskedGlobalRef(MaskedGlobalRef&& other) noexcept
            : encoded_(std::exchange(other.encoded_, 0ULL)) {}

    MaskedGlobalRef& operator=(MaskedGlobalRef&& other) noexcept {
        if (this != &other) {
            encoded_ = std::exchange(other.encoded_, 0ULL);
        }
        return *this;
    }

    static std::uintptr_t encode_raw(jobject ref) noexcept {
        if (ref == nullptr) return 0ULL;
        const auto& k = gref_detail::mask_key();
        const std::uint64_t v = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(ref));
        const std::uint64_t e = (v ^ k.xor_mask) + k.add_salt;
        return static_cast<std::uintptr_t>(e == 0ULL ? (k.xor_mask + k.add_salt) : e);
    }

    static jobject decode_raw(std::uintptr_t encoded) noexcept {
        if (encoded == 0ULL) return nullptr;
        const auto& k = gref_detail::mask_key();
        const std::uint64_t e = static_cast<std::uint64_t>(encoded);
        std::uint64_t v = (e - k.add_salt) ^ k.xor_mask;
        if (v == 0ULL) {
            v = (0ULL - k.add_salt) ^ k.xor_mask;
        }
        return reinterpret_cast<jobject>(static_cast<std::uintptr_t>(v));
    }

    bool empty() const noexcept {
        return encoded_ == 0ULL;
    }

    std::uintptr_t raw_encoded() const noexcept {
        return encoded_;
    }

    jobject decode() const noexcept {
        return decode_raw(encoded_);
    }

    jobject new_local(JNIEnv* jni) const noexcept {
        if (jni == nullptr || encoded_ == 0ULL) return nullptr;
        return jni->NewLocalRef(decode());
    }

    bool is_same(JNIEnv* jni, jobject other) const noexcept {
        if (jni == nullptr || other == nullptr || encoded_ == 0ULL) return false;
        return jni->IsSameObject(decode(), other) == JNI_TRUE;
    }

    void adopt_global(JNIEnv* jni, jobject existing_global) noexcept {
        clear(jni);
        encoded_ = encode_raw(existing_global);
    }

    bool reset(JNIEnv* jni, jobject obj) noexcept {
        if (obj == nullptr) {
            clear(jni);
            return true;
        }
        if (jni == nullptr) return false;
        jobject gref = jni->NewGlobalRef(obj);
        if (gref == nullptr) {
            if (jni->ExceptionCheck()) jni->ExceptionClear();
            return false;
        }
        clear(jni);
        encoded_ = encode_raw(gref);
        return true;
    }

    void clear(JNIEnv* jni) noexcept {
        if (encoded_ != 0ULL) {
            jobject raw = decode_raw(encoded_);
            encoded_ = 0ULL;
            if (jni != nullptr && raw != nullptr) {
                jni->DeleteGlobalRef(raw);
            }
        }
    }

private:
    std::uintptr_t encoded_{0ULL};
};

}  // namespace noc::detail
