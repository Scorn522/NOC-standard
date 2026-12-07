#pragma once

#include <jni.h>
#include <jvmti.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace noc::detail {

inline constexpr char endpoint_name[] = "scorn/noc/launch/NativeEndpoint";
inline constexpr char host_signature[] = "Lscorn/noc/launch/NativeEndpoint";
inline constexpr char game_bridge_name[] = "scorn/noc/NativeBridge";
inline constexpr char game_bridge_signature[] = "Lscorn/noc/NativeBridge;";
inline constexpr char client_name[] = "net/minecraft/client/Minecraft";
inline constexpr char integrity_name[] = "scorn/noc/CoreIntegrity";
inline constexpr jint native_flag = 0x0100;
inline constexpr jlong retired_tag = 1;
inline constexpr jlong zero_health_tag = 2;
inline constexpr jlong executed_entity_class_tag = 0x4E4F4341LL;
inline constexpr jlong protected_holder_tag = 0x4E4F4342LL;
inline constexpr jlong zero_health_clone_class_tag = 0x4E4F4343LL;
inline constexpr unsigned char probe_code[] = {0x1a, 0x11, 0x21, 0x73, 0x82, 0xac};

struct ServiceBaseline {
    std::string name;
    std::vector<unsigned char> bytes;
    jclass host;
};

struct GameBaseline {
    std::string name;
    std::vector<unsigned char> bytes;
};

extern std::atomic<bool> payload_digest_verified;
extern std::atomic<bool> entry_contract_verified;
extern std::atomic<bool> has_protected_holder;

extern jvmtiEnv* runtime;
extern jvmtiEnv* tag_env;
extern JavaVM* java_vm;
extern jclass transform_host;
extern jmethodID transform_method;
extern jmethodID jdk_guard_method;
extern std::atomic<jvmtiEnv*> late_guard;
extern jobject game_ports;
extern std::atomic<int> guard_error;
extern std::atomic<bool> game_audited;

extern std::vector<ServiceBaseline> service_baselines;
extern std::vector<GameBaseline> game_baselines;
extern std::mutex entity_mutex;
extern std::unordered_set<std::string> entity_subclasses;
extern std::unordered_set<std::string> guarded_entity_subclasses;
extern std::unordered_set<std::string> guarded_screen_classes;
extern std::unordered_map<std::string, std::vector<std::string>> pending_entity_children;

extern std::atomic<unsigned int> service_replacements;
extern std::atomic<jclass> prepared_client;
extern std::atomic<jclass> prepared_integrity;
extern std::vector<unsigned char> client_first_load;
extern std::atomic<bool> game_hooks_ready;
extern std::atomic<jobject> game_loader;
extern std::atomic<bool> game_bridge_bound;
extern std::unique_ptr<unsigned char[]> game_bridge_bytes;
extern jint game_bridge_length;

extern std::atomic<unsigned int> client_loads;
extern std::atomic<unsigned int> client_rewrites;
extern std::atomic<unsigned int> client_weaves;
extern std::atomic<unsigned int> game_bridge_replacements;
extern std::vector<std::string> transform_targets;
extern jobject owner_loader;
extern std::unique_ptr<unsigned char[]> reference_bytes;
extern jint reference_length;
extern std::atomic<unsigned int> loads;
extern std::atomic<unsigned int> retransforms;
extern std::atomic<unsigned int> replacements;

extern std::atomic<jclass> cached_entity_cls;
extern std::atomic<jclass> cached_living_cls;
extern std::atomic<jfieldID> cached_removal_reason_fid;
extern std::atomic<jfieldID> cached_level_callback_fid;
extern std::atomic<jfieldID> cached_added_world_fid;
extern std::atomic<jfieldID> cached_invuln_time_fid;
extern std::atomic<jfieldID> cached_entity_data_fid;
extern std::atomic<jfieldID> cached_dead_fid;
extern std::atomic<jfieldID> cached_death_time_fid;
extern std::atomic<jfieldID> cached_hurt_time_fid;
extern std::atomic<jfieldID> cached_data_health_id_fid;
extern std::atomic<jfieldID> cached_accessor_id_fid;
extern std::atomic<jfieldID> cached_items_by_id_fid;
extern std::atomic<jfieldID> cached_is_dirty_fid;
extern std::atomic<jfieldID> cached_data_item_val_fid;
extern std::atomic<jfieldID> cached_data_item_dirty_fid;
extern std::atomic<jclass> cached_linked_int_map_cls;
extern std::atomic<jclass> cached_open_int_map_cls;
extern std::atomic<jclass> cached_tracked_entity_cls;
extern std::atomic<jfieldID> cached_tracked_entity_fid;
extern std::atomic<jclass> cached_hash_map_cls;
extern std::atomic<jclass> cached_array_list_cls;

extern std::atomic<jclass> pinned_early_bridge_cls;
extern std::atomic<jfieldID> pinned_endpoint_fid;
extern std::atomic<jobject> pinned_endpoint;
extern std::atomic<jclass> pinned_native_bridge_cls;
extern std::atomic<jfieldID> pinned_nb_port_fid;
extern std::atomic<jclass> pinned_kernel_cls;
extern std::atomic<jfieldID> pinned_kernel_port_fid;
extern std::atomic<jobject> pinned_port_access;
extern std::atomic<unsigned int> port_field_heals;

template <typename T>
struct JvmtiBuffer {
    T* bytes = nullptr;

    ~JvmtiBuffer() {
        if (bytes != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(bytes));
    }
};

void clear_jni_exception(JNIEnv* jni);
jclass resolve_super_by_sig(JNIEnv* jni, jobject obj, const char* target_sig, std::atomic<jclass>& cache);
jfieldID resolve_field_dual(JNIEnv* jni, jclass cls, const char* srg, const char* official, const char* desc);
jclass ensure_global_jdk_class(JNIEnv* jni, const char* name, std::atomic<jclass>& cache);
bool is_game_loader(JNIEnv* jni, jobject loader);
bool is_game_or_child_loader(JNIEnv* jni, jobject loader);
bool owned_endpoint(JNIEnv* jni, jclass host);
bool read_bool_setting(const char* name, bool default_value);
jint arm_target_breakpoints(JNIEnv* jni, jclass target_cls);
bool retransform_class_safe(JNIEnv* jni, jclass target_cls);
void audit_game_hooks_now(JNIEnv* jni);

}  // namespace noc::detail
