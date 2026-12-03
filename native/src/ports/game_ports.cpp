#include "noc/game_ports.hpp"
#include "noc/bridge_state.hpp"
#include "noc/gl_overlay.hpp"
#include "noc/hotspot_stealth.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/integrity.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <vector>
#include <vector>

namespace noc::detail {

namespace {

std::atomic<jclass> cached_float_cls{nullptr};
std::atomic<jmethodID> cached_float_value_mid{nullptr};
std::atomic<jmethodID> cached_float_valueof_mid{nullptr};
std::atomic<jmethodID> cached_open_map_get_mid{nullptr};
std::atomic<int> cached_klass_guard{-1};

jfieldID resolve_cached_field(JNIEnv* jni, std::atomic<jfieldID>& cache, jclass cls,
        const char* srg, const char* official, const char* desc) {
    jfieldID fid = cache.load(std::memory_order_acquire);
    if (fid != nullptr) return fid;
    if (cls == nullptr) return nullptr;
    fid = resolve_field_dual(jni, cls, srg, official, desc);
    if (fid != nullptr) cache.store(fid, std::memory_order_release);
    return fid;
}

bool set_synched_health_raw(JNIEnv* jni, jobject entity, jclass entity_cls, jclass living_cls,
        jfloat desired_health, bool only_if_unhealthy) {
    if (jni == nullptr || entity == nullptr || entity_cls == nullptr || living_cls == nullptr) return false;
    jfieldID ed_fid = resolve_cached_field(jni, cached_entity_data_fid, entity_cls,
            "f_19804_", "entityData", "Lnet/minecraft/network/syncher/SynchedEntityData;");
    jfieldID acc_static_fid = cached_data_health_id_fid.load(std::memory_order_acquire);
    if (acc_static_fid == nullptr) {
        acc_static_fid = jni->GetStaticFieldID(living_cls, "f_20961_",
                "Lnet/minecraft/network/syncher/EntityDataAccessor;");
        if (acc_static_fid == nullptr || jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            acc_static_fid = jni->GetStaticFieldID(living_cls, "DATA_HEALTH_ID",
                    "Lnet/minecraft/network/syncher/EntityDataAccessor;");
            clear_jni_exception(jni);
        }
        if (acc_static_fid != nullptr) cached_data_health_id_fid.store(acc_static_fid, std::memory_order_release);
    }
    if (ed_fid == nullptr || acc_static_fid == nullptr) return false;
    if (jni->PushLocalFrame(12) != JNI_OK) {
        clear_jni_exception(jni);
        return false;
    }

    bool updated = false;
    jobject entity_data = jni->GetObjectField(entity, ed_fid);
    jobject health_accessor = jni->GetStaticObjectField(living_cls, acc_static_fid);
    if (!jni->ExceptionCheck() && entity_data != nullptr && health_accessor != nullptr) {
        jclass ed_cls = jni->GetObjectClass(entity_data);
        jclass acc_cls = jni->GetObjectClass(health_accessor);
        jfieldID acc_id_fid = resolve_cached_field(jni, cached_accessor_id_fid, acc_cls, "f_135010_", "id", "I");
        jfieldID items_fid = resolve_cached_field(jni, cached_items_by_id_fid, ed_cls,
                "f_135345_", "itemsById", "Lit/unimi/dsi/fastutil/ints/Int2ObjectMap;");
        jfieldID is_dirty_fid = resolve_cached_field(jni, cached_is_dirty_fid, ed_cls, "f_135348_", "isDirty", "Z");
        if (acc_id_fid != nullptr && items_fid != nullptr) {
            const jint health_id = jni->GetIntField(health_accessor, acc_id_fid);
            jobject items_map = jni->GetObjectField(entity_data, items_fid);
            if (!jni->ExceptionCheck() && items_map != nullptr) {
                jclass open_cls = resolve_super_by_sig(jni, items_map,
                        "Lit/unimi/dsi/fastutil/ints/Int2ObjectOpenHashMap;", cached_open_int_map_cls);
                jmethodID get_mid = nullptr;
                jobject data_item = nullptr;
                if (open_cls != nullptr && jni->IsInstanceOf(items_map, open_cls)) {
                    get_mid = cached_open_map_get_mid.load(std::memory_order_acquire);
                    if (get_mid == nullptr) {
                        get_mid = jni->GetMethodID(open_cls, "get", "(I)Ljava/lang/Object;");
                        if (get_mid != nullptr && !jni->ExceptionCheck()) {
                            cached_open_map_get_mid.store(get_mid, std::memory_order_release);
                        }
                    }
                    if (get_mid != nullptr) data_item = jni->CallNonvirtualObjectMethod(items_map, open_cls, get_mid, health_id);
                } else {
                    jclass map_cls = jni->GetObjectClass(items_map);
                    get_mid = map_cls != nullptr ? jni->GetMethodID(map_cls, "get", "(I)Ljava/lang/Object;") : nullptr;
                    if (get_mid != nullptr) data_item = jni->CallObjectMethod(items_map, get_mid, health_id);
                }
                if (!jni->ExceptionCheck() && data_item != nullptr) {
                    jclass item_cls = jni->GetObjectClass(data_item);
                    jfieldID val_fid = resolve_cached_field(jni, cached_data_item_val_fid, item_cls,
                            "f_135391_", "value", "Ljava/lang/Object;");
                    jfieldID dirty_fid = resolve_cached_field(jni, cached_data_item_dirty_fid, item_cls,
                            "f_135392_", "dirty", "Z");
                    jclass float_cls = ensure_global_jdk_class(jni, "java/lang/Float", cached_float_cls);
                    if (val_fid != nullptr && float_cls != nullptr && !jni->ExceptionCheck()) {
                        bool should_write = !only_if_unhealthy;
                        if (only_if_unhealthy) {
                            jobject cur_val = jni->GetObjectField(data_item, val_fid);
                            if (cur_val == nullptr || !jni->IsInstanceOf(cur_val, float_cls)) {
                                should_write = true;
                            } else {
                                jmethodID fv_mid = cached_float_value_mid.load(std::memory_order_acquire);
                                if (fv_mid == nullptr) {
                                    fv_mid = jni->GetMethodID(float_cls, "floatValue", "()F");
                                    if (fv_mid != nullptr && !jni->ExceptionCheck()) {
                                        cached_float_value_mid.store(fv_mid, std::memory_order_release);
                                    }
                                }
                                const float cur_f = fv_mid != nullptr ? jni->CallFloatMethod(cur_val, fv_mid) : 0.0F;
                                if (!std::isfinite(cur_f) || cur_f < desired_health) {
                                    should_write = true;
                                }
                            }
                        }
                        if (should_write) {
                            jmethodID val_of = cached_float_valueof_mid.load(std::memory_order_acquire);
                            if (val_of == nullptr) {
                                val_of = jni->GetStaticMethodID(float_cls, "valueOf", "(F)Ljava/lang/Float;");
                                if (val_of != nullptr && !jni->ExceptionCheck()) {
                                    cached_float_valueof_mid.store(val_of, std::memory_order_release);
                                }
                            }
                            jobject boxed = val_of != nullptr ? jni->CallStaticObjectMethod(float_cls, val_of, desired_health) : nullptr;
                            if (boxed != nullptr && !jni->ExceptionCheck()) {
                                jni->SetObjectField(data_item, val_fid, boxed);
                                if (dirty_fid != nullptr) jni->SetBooleanField(data_item, dirty_fid, JNI_TRUE);
                                if (is_dirty_fid != nullptr) jni->SetBooleanField(entity_data, is_dirty_fid, JNI_TRUE);
                                updated = !jni->ExceptionCheck();
                            }
                        }
                    }
                }
            }
        }
    }
    clear_jni_exception(jni);
    jni->PopLocalFrame(nullptr);
    return updated;
}

bool is_protected_target_class(const char* sig) {
    if (sig == nullptr || sig[0] != 'L') return true;
    static constexpr const char* kProtected[] = {
        "Ljava/", "Ljavax/", "Ljdk/", "Lsun/", "Lcom/sun/",
        "Lnet/minecraft/", "Lcom/mojang/", "Lnet/minecraftforge/", "Lcpw/mods/", "Lscorn/noc/"
    };
    for (const char* prefix : kProtected) {
        if (std::strncmp(sig, prefix, std::strlen(prefix)) == 0) return true;
    }
    return false;
}

}  // namespace

jboolean JNICALL retire(JNIEnv*, jclass, jobject object) {
    platform::arm_current_thread();
    return object != nullptr && tag_env != nullptr && tag_env->SetTag(object, retired_tag) == JVMTI_ERROR_NONE;
}

jboolean JNICALL is_retired(JNIEnv*, jclass, jobject object) {
    platform::arm_current_thread();
    jlong tag = 0;
    return object != nullptr && tag_env != nullptr && tag_env->GetTag(object, &tag) == JVMTI_ERROR_NONE
            && tag == retired_tag;
}

jboolean JNICALL force_entity_removed(JNIEnv* jni, jclass, jobject entity, jobject discarded_reason, jobject null_callback) {
    platform::arm_current_thread();
    verify_and_heal_java_ports(jni);
    if (entity == nullptr || discarded_reason == nullptr) return JNI_FALSE;
    jclass entity_cls = resolve_super_by_sig(jni, entity, "Lnet/minecraft/world/entity/Entity;", cached_entity_cls);
    if (entity_cls == nullptr) return JNI_FALSE;

    jfieldID reason_fid = resolve_cached_field(jni, cached_removal_reason_fid, entity_cls,
            "f_146795_", "removalReason", "Lnet/minecraft/world/entity/Entity$RemovalReason;");
    if (reason_fid == nullptr) return JNI_FALSE;
    jfieldID cb_fid = nullptr;
    if (null_callback != nullptr) {
        cb_fid = resolve_cached_field(jni, cached_level_callback_fid, entity_cls,
                "f_146801_", "levelCallback", "Lnet/minecraft/world/level/entity/EntityInLevelCallback;");
        if (cb_fid == nullptr) {
            return JNI_FALSE;
        }
    }

    jni->SetObjectField(entity, reason_fid, discarded_reason);
    if (jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        return JNI_FALSE;
    }
    if (cb_fid != nullptr) {
        jni->SetObjectField(entity, cb_fid, null_callback);
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            return JNI_FALSE;
        }
    }

    // C1: Direct JNI field lockdown bypassing Java setHealth/SynchedEntityData.set/Forge hooks.
    jfieldID added_fid = resolve_cached_field(jni, cached_added_world_fid, entity_cls,
            "isAddedToWorld", "isAddedToWorld", "Z");
    if (added_fid != nullptr) jni->SetBooleanField(entity, added_fid, JNI_FALSE);
    jfieldID invuln_fid = resolve_cached_field(jni, cached_invuln_time_fid, entity_cls, "f_19802_", "invulnerableTime", "I");
    if (invuln_fid != nullptr) jni->SetIntField(entity, invuln_fid, 0);
    clear_jni_exception(jni);

    jclass living_cls = resolve_super_by_sig(jni, entity, "Lnet/minecraft/world/entity/LivingEntity;", cached_living_cls);
    if (living_cls != nullptr && jni->IsInstanceOf(entity, living_cls)) {
        jfieldID dead_fid = resolve_cached_field(jni, cached_dead_fid, living_cls, "f_20890_", "dead", "Z");
        jfieldID death_time_fid = resolve_cached_field(jni, cached_death_time_fid, living_cls, "f_20919_", "deathTime", "I");
        jfieldID hurt_time_fid = resolve_cached_field(jni, cached_hurt_time_fid, living_cls, "f_20916_", "hurtTime", "I");
        if (dead_fid != nullptr) jni->SetBooleanField(entity, dead_fid, JNI_TRUE);
        if (death_time_fid != nullptr) jni->SetIntField(entity, death_time_fid, 20);
        if (hurt_time_fid != nullptr) jni->SetIntField(entity, hurt_time_fid, 0);
        clear_jni_exception(jni);
        set_synched_health_raw(jni, entity, entity_cls, living_cls, 0.0F, false);
    }
    clear_jni_exception(jni);
    return JNI_TRUE;
}

jint JNICALL detach_slots_native(JNIEnv* jni, jclass, jobject by_id, jobject by_uuid, jobject tick_active,
        jobject chunk_map, jobject section_all, jobject section_by_class, jobject target, jint entity_id, jobject entity_uuid) {
    platform::arm_current_thread();
    verify_and_heal_java_ports(jni);
    refresh_runtime_query_hooks(jni);
    if (target == nullptr || jni->PushLocalFrame(32) != JNI_OK) return 0;
    jint mask = 0;

    auto unwrap_delegate = [&](jobject obj, const char* desc) -> jobject {
        jobject cur = obj;
        for (int depth = 0; cur != nullptr && depth < 4; ++depth) {
            jclass cls = jni->GetObjectClass(cur);
            if (cls == nullptr) {
                clear_jni_exception(jni);
                break;
            }
            jfieldID fid = jni->GetFieldID(cls, "delegate", desc);
            jni->DeleteLocalRef(cls);
            if (jni->ExceptionCheck() || fid == nullptr) {
                clear_jni_exception(jni);
                break;
            }
            jobject next = jni->GetObjectField(cur, fid);
            if (jni->ExceptionCheck() || next == nullptr || jni->IsSameObject(cur, next)) {
                clear_jni_exception(jni);
                if (next != nullptr) jni->DeleteLocalRef(next);
                break;
            }
            if (cur != obj) jni->DeleteLocalRef(cur);
            cur = next;
        }
        return cur;
    };
    by_id = unwrap_delegate(by_id, "Lit/unimi/dsi/fastutil/ints/Int2ObjectMap;");
    by_uuid = unwrap_delegate(by_uuid, "Ljava/util/Map;");
    tick_active = unwrap_delegate(tick_active, "Lit/unimi/dsi/fastutil/ints/Int2ObjectMap;");
    chunk_map = unwrap_delegate(chunk_map, "Lit/unimi/dsi/fastutil/ints/Int2ObjectMap;");

    jclass hash_map_cls = ensure_global_jdk_class(jni, "java/util/HashMap", cached_hash_map_cls);
    jclass array_list_cls = ensure_global_jdk_class(jni, "java/util/ArrayList", cached_array_list_cls);

    auto remove_int_map = [&](jobject map, const char* sig, std::atomic<jclass>& cls_cache, int bit) {
        if (map == nullptr) return;
        jclass super_cls = resolve_super_by_sig(jni, map, sig, cls_cache);
        if (super_cls != nullptr && jni->IsInstanceOf(map, super_cls)) {
            jmethodID get_mid = jni->GetMethodID(super_cls, "get", "(I)Ljava/lang/Object;");
            jmethodID rem_mid = jni->GetMethodID(super_cls, "remove", "(I)Ljava/lang/Object;");
            if (get_mid != nullptr && rem_mid != nullptr) {
                jobject cur = jni->CallNonvirtualObjectMethod(map, super_cls, get_mid, entity_id);
                if (!jni->ExceptionCheck() && cur != nullptr && jni->IsSameObject(cur, target)) {
                    jni->CallNonvirtualObjectMethod(map, super_cls, rem_mid, entity_id);
                    if (!jni->ExceptionCheck()) mask |= bit;
                }
            }
            clear_jni_exception(jni);
            return;
        }
        jclass runtime_cls = jni->GetObjectClass(map);
        jmethodID get_mid = runtime_cls ? jni->GetMethodID(runtime_cls, "get", "(I)Ljava/lang/Object;") : nullptr;
        jmethodID rem_mid = runtime_cls ? jni->GetMethodID(runtime_cls, "remove", "(I)Ljava/lang/Object;") : nullptr;
        if (get_mid != nullptr && rem_mid != nullptr) {
            jobject cur = jni->CallObjectMethod(map, get_mid, entity_id);
            if (!jni->ExceptionCheck() && cur != nullptr && jni->IsSameObject(cur, target)) {
                jni->CallObjectMethod(map, rem_mid, entity_id);
                if (!jni->ExceptionCheck()) mask |= bit;
            }
        }
        clear_jni_exception(jni);
    };

    remove_int_map(by_id, "Lit/unimi/dsi/fastutil/ints/Int2ObjectLinkedOpenHashMap;", cached_linked_int_map_cls, 1);

    if (by_uuid != nullptr && entity_uuid != nullptr) {
        if (hash_map_cls != nullptr && jni->IsInstanceOf(by_uuid, hash_map_cls)) {
            jmethodID get_mid = jni->GetMethodID(hash_map_cls, "get", "(Ljava/lang/Object;)Ljava/lang/Object;");
            jmethodID rem_mid = jni->GetMethodID(hash_map_cls, "remove", "(Ljava/lang/Object;)Ljava/lang/Object;");
            if (get_mid != nullptr && rem_mid != nullptr) {
                jobject cur = jni->CallNonvirtualObjectMethod(by_uuid, hash_map_cls, get_mid, entity_uuid);
                if (!jni->ExceptionCheck() && cur != nullptr && jni->IsSameObject(cur, target)) {
                    jni->CallNonvirtualObjectMethod(by_uuid, hash_map_cls, rem_mid, entity_uuid);
                    if (!jni->ExceptionCheck()) mask |= 2;
                }
            }
            clear_jni_exception(jni);
        } else {
            jclass runtime_cls = jni->GetObjectClass(by_uuid);
            jmethodID get_mid = runtime_cls ? jni->GetMethodID(runtime_cls, "get", "(Ljava/lang/Object;)Ljava/lang/Object;") : nullptr;
            jmethodID rem_mid = runtime_cls ? jni->GetMethodID(runtime_cls, "remove", "(Ljava/lang/Object;)Ljava/lang/Object;") : nullptr;
            if (get_mid != nullptr && rem_mid != nullptr) {
                jobject cur = jni->CallObjectMethod(by_uuid, get_mid, entity_uuid);
                if (!jni->ExceptionCheck() && cur != nullptr && jni->IsSameObject(cur, target)) {
                    jni->CallObjectMethod(by_uuid, rem_mid, entity_uuid);
                    if (!jni->ExceptionCheck()) mask |= 2;
                }
            }
            clear_jni_exception(jni);
        }
    }

    remove_int_map(tick_active, "Lit/unimi/dsi/fastutil/ints/Int2ObjectLinkedOpenHashMap;", cached_linked_int_map_cls, 4);

    if (chunk_map != nullptr) {
        jclass open_cls = resolve_super_by_sig(jni, chunk_map,
                "Lit/unimi/dsi/fastutil/ints/Int2ObjectOpenHashMap;", cached_open_int_map_cls);
        jobject tracked = nullptr;
        jmethodID open_rem_mid = nullptr;
        if (open_cls != nullptr && jni->IsInstanceOf(chunk_map, open_cls)) {
            jmethodID get_mid = jni->GetMethodID(open_cls, "get", "(I)Ljava/lang/Object;");
            open_rem_mid = jni->GetMethodID(open_cls, "remove", "(I)Ljava/lang/Object;");
            if (get_mid != nullptr) tracked = jni->CallNonvirtualObjectMethod(chunk_map, open_cls, get_mid, entity_id);
        } else {
            jclass runtime_cls = jni->GetObjectClass(chunk_map);
            jmethodID get_mid = runtime_cls ? jni->GetMethodID(runtime_cls, "get", "(I)Ljava/lang/Object;") : nullptr;
            open_rem_mid = runtime_cls ? jni->GetMethodID(runtime_cls, "remove", "(I)Ljava/lang/Object;") : nullptr;
            if (get_mid != nullptr) tracked = jni->CallObjectMethod(chunk_map, get_mid, entity_id);
        }
        if (!jni->ExceptionCheck() && tracked != nullptr && open_rem_mid != nullptr) {
            jclass tracked_cls = resolve_super_by_sig(jni, tracked,
                    "Lnet/minecraft/server/level/ChunkMap$TrackedEntity;", cached_tracked_entity_cls);
            jfieldID ent_fid = cached_tracked_entity_fid.load();
            if (ent_fid == nullptr && tracked_cls != nullptr) {
                ent_fid = resolve_field_dual(jni, tracked_cls, "f_140472_", "entity",
                        "Lnet/minecraft/world/entity/Entity;");
                if (ent_fid != nullptr) cached_tracked_entity_fid.store(ent_fid);
            }
            if (ent_fid != nullptr) {
                jobject tracked_ent = jni->GetObjectField(tracked, ent_fid);
                if (!jni->ExceptionCheck() && tracked_ent != nullptr && jni->IsSameObject(tracked_ent, target)) {
                    if (open_cls != nullptr && jni->IsInstanceOf(chunk_map, open_cls)) {
                        jni->CallNonvirtualObjectMethod(chunk_map, open_cls, open_rem_mid, entity_id);
                    } else {
                        jni->CallObjectMethod(chunk_map, open_rem_mid, entity_id);
                    }
                    if (!jni->ExceptionCheck()) mask |= 8;
                }
            }
        }
        clear_jni_exception(jni);
    }

    auto remove_identity_from_list = [&](jobject list) -> bool {
        if (list == nullptr) return false;
        bool removed = false;
        const bool is_al = array_list_cls != nullptr && jni->IsInstanceOf(list, array_list_cls);
        jclass cls = is_al ? array_list_cls : jni->GetObjectClass(list);
        if (cls == nullptr) return false;
        jmethodID size_mid = jni->GetMethodID(cls, "size", "()I");
        jmethodID get_mid = jni->GetMethodID(cls, "get", "(I)Ljava/lang/Object;");
        jmethodID rem_mid = jni->GetMethodID(cls, "remove", "(I)Ljava/lang/Object;");
        if (size_mid != nullptr && get_mid != nullptr && rem_mid != nullptr) {
            jint size = is_al ? jni->CallNonvirtualIntMethod(list, array_list_cls, size_mid)
                              : jni->CallIntMethod(list, size_mid);
            if (!jni->ExceptionCheck()) {
                for (jint i = size - 1; i >= 0; --i) {
                    jobject elem = is_al ? jni->CallNonvirtualObjectMethod(list, array_list_cls, get_mid, i)
                                         : jni->CallObjectMethod(list, get_mid, i);
                    if (jni->ExceptionCheck()) {
                        clear_jni_exception(jni);
                        break;
                    }
                    if (elem != nullptr && jni->IsSameObject(elem, target)) {
                        if (is_al) jni->CallNonvirtualObjectMethod(list, array_list_cls, rem_mid, i);
                        else jni->CallObjectMethod(list, rem_mid, i);
                        if (!jni->ExceptionCheck()) removed = true;
                        else clear_jni_exception(jni);
                    }
                    if (elem != nullptr) jni->DeleteLocalRef(elem);
                }
            }
        }
        clear_jni_exception(jni);
        return removed;
    };

    if (remove_identity_from_list(section_all)) mask |= 16;

    if (section_by_class != nullptr) {
        jobject values = nullptr;
        if (hash_map_cls != nullptr && jni->IsInstanceOf(section_by_class, hash_map_cls)) {
            jmethodID val_mid = jni->GetMethodID(hash_map_cls, "values", "()Ljava/util/Collection;");
            if (val_mid != nullptr) values = jni->CallNonvirtualObjectMethod(section_by_class, hash_map_cls, val_mid);
        } else {
            jclass map_cls = jni->GetObjectClass(section_by_class);
            jmethodID val_mid = map_cls ? jni->GetMethodID(map_cls, "values", "()Ljava/util/Collection;") : nullptr;
            if (val_mid != nullptr) values = jni->CallObjectMethod(section_by_class, val_mid);
        }
        if (!jni->ExceptionCheck() && values != nullptr) {
            jclass col_cls = jni->FindClass("java/util/Collection");
            jmethodID to_arr = col_cls ? jni->GetMethodID(col_cls, "toArray", "()[Ljava/lang/Object;") : nullptr;
            if (to_arr != nullptr) {
                auto arr = static_cast<jobjectArray>(jni->CallObjectMethod(values, to_arr));
                if (!jni->ExceptionCheck() && arr != nullptr) {
                    const jsize len = jni->GetArrayLength(arr);
                    for (jsize i = 0; i < len; ++i) {
                        jobject bucket = jni->GetObjectArrayElement(arr, i);
                        if (bucket != nullptr && remove_identity_from_list(bucket)) mask |= 32;
                        if (bucket != nullptr) jni->DeleteLocalRef(bucket);
                    }
                }
            }
        }
        clear_jni_exception(jni);
    }

    jni->PopLocalFrame(nullptr);
    return mask;
}

jboolean JNICALL install_kernel(JNIEnv* jni, jclass, jobject loader, jbyteArray bytes) {
    if (loader == nullptr || bytes == nullptr || game_ports == nullptr
            || !verify_kernel_digest(jni, bytes)) return JNI_FALSE;
    static std::atomic<jclass> kernel_cls{nullptr};
    jclass cls = kernel_cls.load();
    if (cls == nullptr) {
        const jint len = jni->GetArrayLength(bytes);
        if (len < 16) return JNI_FALSE;
        std::vector<jbyte> buf(len);
        jni->GetByteArrayRegion(bytes, 0, len, buf.data());
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            return JNI_FALSE;
        }
        jclass defined = jni->DefineClass("scorn/noc/CombatKernel", loader, buf.data(), len);
        if (defined == nullptr || jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            return JNI_FALSE;
        }
        auto global = static_cast<jclass>(jni->NewGlobalRef(defined));
        jni->DeleteLocalRef(defined);
        if (global == nullptr) return JNI_FALSE;
        jclass expected = nullptr;
        if (!kernel_cls.compare_exchange_strong(expected, global)) {
            jni->DeleteGlobalRef(global);
            cls = expected;
        } else {
            cls = global;
        }
    }
    jmethodID bootstrap = jni->GetStaticMethodID(cls, "bootstrap", "(Ljava/lang/invoke/MethodHandle;)V");
    if (bootstrap == nullptr || jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        return JNI_FALSE;
    }
    jclass loader_type = jni->FindClass("java/lang/ClassLoader");
    jmethodID load = loader_type == nullptr ? nullptr : jni->GetMethodID(loader_type,
            "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring name = jni->NewStringUTF("scorn.noc.NativeBridge");
    jclass bridge = load == nullptr || name == nullptr ? nullptr
            : static_cast<jclass>(jni->CallObjectMethod(loader, load, name));
    if (name != nullptr) jni->DeleteLocalRef(name);
    if (loader_type != nullptr) jni->DeleteLocalRef(loader_type);
    if (bridge == nullptr || jni->ExceptionCheck()) {
        if (bridge != nullptr) jni->DeleteLocalRef(bridge);
        clear_jni_exception(jni); return JNI_FALSE;
    }
    jmethodID accessor = jni->GetStaticMethodID(bridge, "kernelPortAccess", "()Ljava/lang/invoke/MethodHandle;");
    jobject port_access = accessor == nullptr ? nullptr : jni->CallStaticObjectMethod(bridge, accessor);
    if (port_access == nullptr || jni->ExceptionCheck()) {
        jni->DeleteLocalRef(bridge);
        clear_jni_exception(jni);
        return JNI_FALSE;
    }
    if (pinned_port_access.load(std::memory_order_acquire) == nullptr) {
        jfieldID nb_fid = jni->GetStaticFieldID(bridge, "portAccess", "Ljava/lang/invoke/MethodHandle;");
        jfieldID kern_fid = jni->GetStaticFieldID(cls, "nativePortAccess", "Ljava/lang/invoke/MethodHandle;");
        clear_jni_exception(jni);
        auto nb_global = static_cast<jclass>(jni->NewGlobalRef(bridge));
        jobject pa_global = jni->NewGlobalRef(port_access);
        if (nb_global != nullptr && pa_global != nullptr && nb_fid != nullptr && kern_fid != nullptr) {
            jclass exp_nb = nullptr;
            if (!pinned_native_bridge_cls.compare_exchange_strong(exp_nb, nb_global)) {
                jni->DeleteGlobalRef(nb_global);
            }
            pinned_nb_port_fid.store(nb_fid, std::memory_order_release);
            jclass exp_k = nullptr;
            if (pinned_kernel_cls.load(std::memory_order_acquire) == nullptr) {
                auto k_global = static_cast<jclass>(jni->NewGlobalRef(cls));
                if (k_global != nullptr && !pinned_kernel_cls.compare_exchange_strong(exp_k, k_global)) {
                    jni->DeleteGlobalRef(k_global);
                }
            }
            pinned_kernel_port_fid.store(kern_fid, std::memory_order_release);
            jobject exp_pa = nullptr;
            if (!pinned_port_access.compare_exchange_strong(exp_pa, pa_global, std::memory_order_acq_rel)) {
                jni->DeleteGlobalRef(pa_global);
            }
        } else {
            if (nb_global != nullptr) jni->DeleteGlobalRef(nb_global);
            if (pa_global != nullptr) jni->DeleteGlobalRef(pa_global);
        }
    }
    jni->DeleteLocalRef(bridge);
    jni->CallStaticVoidMethod(cls, bootstrap, port_access);
    jni->DeleteLocalRef(port_access);
    if (jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        return JNI_FALSE;
    }
    return JNI_TRUE;
}

jint JNICALL neutralize_target(JNIEnv* jni, jclass, jobject target, jclass stub_template_cls, jint mode_flags) {
    platform::arm_current_thread();
    verify_and_heal_java_ports(jni);
    if (jni == nullptr || target == nullptr || runtime == nullptr) return 0;
    if (jni->PushLocalFrame(8) != JNI_OK) {
        clear_jni_exception(jni);
        return 0;
    }
    jint applied = 0;
    jclass cur = jni->GetObjectClass(target);
    for (int depth = 0; depth < 8 && cur != nullptr; ++depth) {
        JvmtiBuffer<char> sig;
        if (runtime->GetClassSignature(cur, &sig.bytes, nullptr) != JVMTI_ERROR_NONE
                || is_protected_target_class(sig.bytes)) {
            jni->DeleteLocalRef(cur);
            break;
        }
        const bool is_isolated_shell = sig.bytes != nullptr
                && (std::strstr(sig.bytes, "NocShadowShell") != nullptr
                        || std::strstr(sig.bytes, "NocSiblingShell") != nullptr);
        if ((mode_flags & 1) != 0 && !is_isolated_shell && retransform_class_safe(jni, cur)) {
            applied |= 1;
        }
        // Only patch InstanceKlass vtables in-place on per-instance hidden shells;
        // shared entity classes use per-instance KlassShadow + Retransform + tagged breakpoints
        // so subsequently spawned instances of the same class are never poisoned.
        if ((mode_flags & 2) != 0 && is_isolated_shell && stub_template_cls != nullptr
                && read_bool_setting("noc.vtableHijack", true)
                && hotspot::redirect_target_methods(jni, runtime, cur, stub_template_cls) > 0) {
            applied |= 2;
        }
        if ((mode_flags & 4) != 0 && !is_isolated_shell && read_bool_setting("noc.breakpointGuard", true)
                && arm_target_breakpoints(jni, cur) > 0) {
            applied |= 4;
        }
        jclass parent = jni->GetSuperclass(cur);
        jni->DeleteLocalRef(cur);
        cur = parent;
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            if (cur != nullptr) jni->DeleteLocalRef(cur);
            cur = nullptr;
        }
    }
    clear_jni_exception(jni);
    jni->PopLocalFrame(nullptr);
    return applied;
}

jlong JNICALL repair_holder_native(JNIEnv* jni, jclass, jobject player, jobject expected_entity_data,
        jlong expected_klasses_packed, jfloat min_health) {
    platform::arm_current_thread();
    if (jni == nullptr || player == nullptr) return 0;
    ScopedNocSelfJni self_jni;

    int kg_cached = cached_klass_guard.load(std::memory_order_acquire);
    if (kg_cached < 0) {
        kg_cached = read_bool_setting("noc.klassGuard", true) ? 1 : 0;
        cached_klass_guard.store(kg_cached, std::memory_order_release);
    }
    const bool check_klass = (kg_cached != 0);
    if (expected_klasses_packed == 0) {
        if (!check_klass) return 0;
        const auto pk = static_cast<std::uint64_t>(hotspot::read_compressed_klass(jni, player));
        const auto dk = static_cast<std::uint64_t>(
                expected_entity_data != nullptr ? hotspot::read_compressed_klass(jni, expected_entity_data) : 0U);
        return static_cast<jlong>((pk << 32) | dk);
    }

    if (check_klass) {
        const auto exp_pk = static_cast<std::uint32_t>(static_cast<std::uint64_t>(expected_klasses_packed) >> 32);
        const auto exp_dk = static_cast<std::uint32_t>(static_cast<std::uint64_t>(expected_klasses_packed) & 0xffffffffULL);
        if (exp_pk != 0) hotspot::restore_compressed_klass(jni, player, exp_pk);
        if (exp_dk != 0 && expected_entity_data != nullptr) {
            hotspot::restore_compressed_klass(jni, expected_entity_data, exp_dk);
        }
    }

    jclass entity_cls = resolve_super_by_sig(jni, player, "Lnet/minecraft/world/entity/Entity;", cached_entity_cls);
    if (entity_cls != nullptr) {
        if (expected_entity_data != nullptr) {
            jfieldID ed_fid = resolve_cached_field(jni, cached_entity_data_fid, entity_cls,
                    "f_19804_", "entityData", "Lnet/minecraft/network/syncher/SynchedEntityData;");
            if (ed_fid != nullptr) {
                jobject current_data = jni->GetObjectField(player, ed_fid);
                if (!jni->ExceptionCheck() && (current_data == nullptr || !jni->IsSameObject(current_data, expected_entity_data))) {
                    jni->SetObjectField(player, ed_fid, expected_entity_data);
                }
                if (current_data != nullptr) jni->DeleteLocalRef(current_data);
                clear_jni_exception(jni);
            }
        }
        jfieldID reason_fid = resolve_cached_field(jni, cached_removal_reason_fid, entity_cls,
                "f_146795_", "removalReason", "Lnet/minecraft/world/entity/Entity$RemovalReason;");
        if (reason_fid != nullptr) jni->SetObjectField(player, reason_fid, nullptr);
        jfieldID added_fid = resolve_cached_field(jni, cached_added_world_fid, entity_cls,
                "isAddedToWorld", "isAddedToWorld", "Z");
        if (added_fid != nullptr) jni->SetBooleanField(player, added_fid, JNI_TRUE);
        clear_jni_exception(jni);

        jclass living_cls = resolve_super_by_sig(jni, player, "Lnet/minecraft/world/entity/LivingEntity;", cached_living_cls);
        if (living_cls != nullptr) {
            jfieldID dead_fid = resolve_cached_field(jni, cached_dead_fid, living_cls, "f_20890_", "dead", "Z");
            jfieldID death_time_fid = resolve_cached_field(jni, cached_death_time_fid, living_cls, "f_20919_", "deathTime", "I");
            jfieldID hurt_time_fid = resolve_cached_field(jni, cached_hurt_time_fid, living_cls, "f_20916_", "hurtTime", "I");
            static std::atomic<jfieldID> cached_hurt_dur_fid{nullptr};
            jfieldID hurt_dur_fid = resolve_cached_field(jni, cached_hurt_dur_fid, living_cls, "f_20917_", "hurtDuration", "I");
            static std::atomic<jfieldID> cached_hurt_marked_fid{nullptr};
            jfieldID hurt_marked_fid = resolve_cached_field(jni, cached_hurt_marked_fid, entity_cls, "f_19864_", "hurtMarked", "Z");
            if (dead_fid != nullptr) jni->SetBooleanField(player, dead_fid, JNI_FALSE);
            if (death_time_fid != nullptr) jni->SetIntField(player, death_time_fid, 0);
            if (hurt_time_fid != nullptr) jni->SetIntField(player, hurt_time_fid, 0);
            if (hurt_dur_fid != nullptr) jni->SetIntField(player, hurt_dur_fid, 0);
            if (hurt_marked_fid != nullptr) jni->SetBooleanField(player, hurt_marked_fid, JNI_FALSE);
            clear_jni_exception(jni);
            const float target_hp = (std::isfinite(min_health) && min_health >= 20.0F) ? min_health : 20.0F;
            set_synched_health_raw(jni, player, entity_cls, living_cls, target_hp, true);
        }
    }

    if (expected_klasses_packed != 0) {
        stealth::refresh_holder_watch_if_needed(jni);
        return expected_klasses_packed;
    }
    stealth::refresh_holder_watch_if_needed(jni);
    const auto cur_pk = check_klass ? static_cast<std::uint64_t>(hotspot::read_compressed_klass(jni, player)) : 0ULL;
    const auto cur_dk = (check_klass && expected_entity_data != nullptr)
            ? static_cast<std::uint64_t>(hotspot::read_compressed_klass(jni, expected_entity_data)) : 0ULL;
    return static_cast<jlong>((cur_pk << 32) | cur_dk);
}

jint JNICALL set_overlay_state(JNIEnv* jni, jclass, jint flags) {
    platform::arm_current_thread();
    if ((flags & 0x10000) != 0) {
        audit_game_hooks_now(jni);
    }
    return static_cast<jint>(platform::set_gl_overlay_state(flags & 0xffff));
}

jobject JNICALL bridge_inspect(JNIEnv* jni, jclass, jint op, jobject a, jobject b, jobject c, jlong d, jlong e) {
    platform::arm_current_thread();
    return stealth::handle_inspect(jni, runtime, tag_env, op, a, b, c, d, e);
}

jlong JNICALL bridge_operate(JNIEnv* jni, jclass, jint op, jobject a, jobject b, jobject c, jlong d, jlong e) {
    platform::arm_current_thread();
    return stealth::handle_operate(jni, runtime, tag_env, late_guard.load(std::memory_order_acquire),
            op, a, b, c, d, e);
}

}  // namespace noc::detail
