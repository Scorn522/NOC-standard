#include "hotspot_stealth_internal.hpp"
#include "noc/bridge_state.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/jvmti_guard.hpp"

#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>
#include <windows.h>

namespace noc::stealth::internal {
namespace {

using noc::detail::JvmtiBuffer;

bool is_system_or_engine_sig(const char* sig) {
    if (sig == nullptr || sig[0] == '\0') return true;
    static constexpr const char* kSysPrefixes[] = {
            "Ljava/",
            "Ljavax/",
            "Ljdk/",
            "Lsun/",
            "Lcom/sun/",
            "Lnet/minecraft/",
            "Lcom/mojang/",
            "Lnet/minecraftforge/",
            "Lcpw/mods/",
            "Lorg/spongepowered/",
            "Lorg/objectweb/",
            "Lorg/apache/",
            "Lcom/google/",
            "Lio/netty/",
            "Lorg/lwjgl/",
            "Lorg/slf4j/",
            "Lscorn/noc/",
    };
    for (const char* prefix : kSysPrefixes) {
        if (std::strncmp(sig, prefix, std::strlen(prefix)) == 0) {
            return true;
        }
    }
    return false;
}

bool sig_matches_pkg(const char* sig, const std::string& sig_prefix, const std::string& sig_exact) {
    if (sig == nullptr || sig[0] == '\0' || is_system_or_engine_sig(sig)) {
        return false;
    }
    if (std::strncmp(sig, sig_prefix.c_str(), sig_prefix.size()) == 0) {
        return true;
    }
    if (!sig_exact.empty() && std::strcmp(sig, sig_exact.c_str()) == 0) {
        return true;
    }
    return false;
}

std::string jstring_to_utf8(JNIEnv* jni, jstring str) {
    if (jni == nullptr || str == nullptr) return {};
    const char* utf = jni->GetStringUTFChars(str, nullptr);
    if (utf == nullptr) {
        clear_exc(jni);
        return {};
    }
    std::string out(utf);
    jni->ReleaseStringUTFChars(str, utf);
    return out;
}

void neutralize_runnable_if_foreign(JNIEnv* jni, jvmtiEnv* runtime, jobject obj) {
    if (jni == nullptr || runtime == nullptr || obj == nullptr) return;
    jclass cls = jni->GetObjectClass(obj);
    if (cls == nullptr) {
        clear_exc(jni);
        return;
    }
    jmethodID run_mid = jni->GetMethodID(cls, "run", "()V");
    clear_exc(jni);
    if (run_mid != nullptr) {
        hotspot::direct_neutralize_single_method(jni, runtime, run_mid, "()V");
    }
    jni->DeleteLocalRef(cls);
}

struct ScrubRefs {
    jclass collection_cls{nullptr};
    jmethodID collection_clear{nullptr};
    jclass map_cls{nullptr};
    jmethodID map_clear{nullptr};
    jclass atomic_ref_cls{nullptr};
    jmethodID atomic_ref_get_and_set{nullptr};
    jclass atomic_bool_cls{nullptr};
    jmethodID atomic_bool_set{nullptr};
    jclass runnable_cls{nullptr};
    jclass class_cls{nullptr};
    jclass classloader_cls{nullptr};
    jclass thread_cls{nullptr};
    jclass thread_group_cls{nullptr};
    jclass module_cls{nullptr};
    jclass object_array_cls{nullptr};
    jclass field_cls{nullptr};
    jmethodID field_get_name{nullptr};
    jmethodID field_get_type{nullptr};
    jmethodID field_get_modifiers{nullptr};
    jmethodID field_get{nullptr};
    jmethodID field_set{nullptr};
    jmethodID field_set_boolean{nullptr};
    jmethodID field_set_accessible{nullptr};
    jmethodID class_get_declared_fields{nullptr};
    jmethodID class_get_superclass{nullptr};
    jclass bool_primitive{nullptr};
    jmethodID class_is_primitive{nullptr};
};

bool init_scrub_refs(JNIEnv* jni, ScrubRefs& r) {
    r.collection_cls = jni->FindClass("java/util/Collection");
    r.collection_clear = r.collection_cls ? jni->GetMethodID(r.collection_cls, "clear", "()V") : nullptr;
    r.map_cls = jni->FindClass("java/util/Map");
    r.map_clear = r.map_cls ? jni->GetMethodID(r.map_cls, "clear", "()V") : nullptr;
    r.atomic_ref_cls = jni->FindClass("java/util/concurrent/atomic/AtomicReference");
    r.atomic_ref_get_and_set = r.atomic_ref_cls
            ? jni->GetMethodID(r.atomic_ref_cls, "getAndSet", "(Ljava/lang/Object;)Ljava/lang/Object;")
            : nullptr;
    r.atomic_bool_cls = jni->FindClass("java/util/concurrent/atomic/AtomicBoolean");
    r.atomic_bool_set = r.atomic_bool_cls ? jni->GetMethodID(r.atomic_bool_cls, "set", "(Z)V") : nullptr;
    r.runnable_cls = jni->FindClass("java/lang/Runnable");
    r.class_cls = jni->FindClass("java/lang/Class");
    r.classloader_cls = jni->FindClass("java/lang/ClassLoader");
    r.thread_cls = jni->FindClass("java/lang/Thread");
    r.thread_group_cls = jni->FindClass("java/lang/ThreadGroup");
    r.module_cls = jni->FindClass("java/lang/Module");
    r.object_array_cls = jni->FindClass("[Ljava/lang/Object;");
    r.field_cls = jni->FindClass("java/lang/reflect/Field");
    if (r.field_cls != nullptr) {
        r.field_get_name = jni->GetMethodID(r.field_cls, "getName", "()Ljava/lang/String;");
        r.field_get_type = jni->GetMethodID(r.field_cls, "getType", "()Ljava/lang/Class;");
        r.field_get_modifiers = jni->GetMethodID(r.field_cls, "getModifiers", "()I");
        r.field_get = jni->GetMethodID(r.field_cls, "get", "(Ljava/lang/Object;)Ljava/lang/Object;");
        r.field_set = jni->GetMethodID(r.field_cls, "set", "(Ljava/lang/Object;Ljava/lang/Object;)V");
        r.field_set_boolean = jni->GetMethodID(r.field_cls, "setBoolean", "(Ljava/lang/Object;Z)V");
        r.field_set_accessible = jni->GetMethodID(r.field_cls, "setAccessible", "(Z)V");
    }
    if (r.class_cls != nullptr) {
        r.class_get_declared_fields = jni->GetMethodID(
                r.class_cls, "getDeclaredFields", "()[Ljava/lang/reflect/Field;");
        r.class_get_superclass = jni->GetMethodID(r.class_cls, "getSuperclass", "()Ljava/lang/Class;");
        r.class_is_primitive = jni->GetMethodID(r.class_cls, "isPrimitive", "()Z");
        jclass bool_wrapper = jni->FindClass("java/lang/Boolean");
        jfieldID type_fid = bool_wrapper
                ? jni->GetStaticFieldID(bool_wrapper, "TYPE", "Ljava/lang/Class;")
                : nullptr;
        if (type_fid != nullptr) {
            r.bool_primitive = static_cast<jclass>(jni->GetStaticObjectField(bool_wrapper, type_fid));
        }
        if (bool_wrapper != nullptr) jni->DeleteLocalRef(bool_wrapper);
    }
    clear_exc(jni);
    return r.class_cls != nullptr && r.object_array_cls != nullptr;
}

bool contains_same_obj(JNIEnv* jni, const std::vector<jobject>& visited, jobject obj) {
    for (jobject v : visited) {
        if (jni->IsSameObject(v, obj) == JNI_TRUE) {
            return true;
        }
    }
    return false;
}

void scrub_hidden_class_data_value(JNIEnv* jni, jvmtiEnv* runtime, const ScrubRefs& r,
        jobject val, const std::string& sig_prefix, const std::string& sig_exact,
        std::vector<jobject>& visited, int depth) {
    if (val == nullptr || depth > 2 || visited.size() >= 64) return;
    if (contains_same_obj(jni, visited, val)) return;
    jobject ref = jni->NewLocalRef(val);
    if (ref == nullptr) {
        clear_exc(jni);
        return;
    }
    visited.push_back(ref);

    if ((r.class_cls && jni->IsInstanceOf(val, r.class_cls))
            || (r.classloader_cls && jni->IsInstanceOf(val, r.classloader_cls))
            || (r.thread_cls && jni->IsInstanceOf(val, r.thread_cls))
            || (r.thread_group_cls && jni->IsInstanceOf(val, r.thread_group_cls))
            || (r.module_cls && jni->IsInstanceOf(val, r.module_cls))) {
        return;
    }

    jclass val_cls = jni->GetObjectClass(val);
    if (val_cls == nullptr) {
        clear_exc(jni);
        return;
    }
    JvmtiBuffer<char> val_sig;
    const bool got_sig = (runtime->GetClassSignature(val_cls, &val_sig.bytes, nullptr) == JVMTI_ERROR_NONE)
            && val_sig.bytes != nullptr;
    const bool val_system = !got_sig || is_system_or_engine_sig(val_sig.bytes);

    if (r.runnable_cls && jni->IsInstanceOf(val, r.runnable_cls) && !val_system) {
        neutralize_runnable_if_foreign(jni, runtime, val);
    }

    if (r.collection_cls && r.collection_clear && jni->IsInstanceOf(val, r.collection_cls)) {
        jni->CallVoidMethod(val, r.collection_clear);
        clear_exc(jni);
        jni->DeleteLocalRef(val_cls);
        return;
    }
    if (r.map_cls && r.map_clear && jni->IsInstanceOf(val, r.map_cls)) {
        jni->CallVoidMethod(val, r.map_clear);
        clear_exc(jni);
        jni->DeleteLocalRef(val_cls);
        return;
    }
    if (r.atomic_ref_cls && r.atomic_ref_get_and_set && jni->IsInstanceOf(val, r.atomic_ref_cls)) {
        jobject prev = jni->CallObjectMethod(val, r.atomic_ref_get_and_set, nullptr);
        clear_exc(jni);
        if (prev != nullptr) {
            scrub_hidden_class_data_value(jni, runtime, r, prev, sig_prefix, sig_exact, visited, depth + 1);
            jni->DeleteLocalRef(prev);
        }
        jni->DeleteLocalRef(val_cls);
        return;
    }
    if (r.atomic_bool_cls && r.atomic_bool_set && jni->IsInstanceOf(val, r.atomic_bool_cls)) {
        jni->CallVoidMethod(val, r.atomic_bool_set, JNI_FALSE);
        clear_exc(jni);
        jni->DeleteLocalRef(val_cls);
        return;
    }
    if (r.object_array_cls && jni->IsInstanceOf(val, r.object_array_cls)) {
        auto arr = static_cast<jobjectArray>(val);
        const jsize len = jni->GetArrayLength(arr);
        const jsize cap = len > 32 ? 32 : len;
        for (jsize i = 0; i < cap; ++i) {
            jobject elem = jni->GetObjectArrayElement(arr, i);
            if (elem == nullptr) continue;
            scrub_hidden_class_data_value(jni, runtime, r, elem, sig_prefix, sig_exact, visited, depth + 1);
            jni->SetObjectArrayElement(arr, i, nullptr);
            clear_exc(jni);
            jni->DeleteLocalRef(elem);
        }
        jni->DeleteLocalRef(val_cls);
        return;
    }

    if (!got_sig || !sig_matches_pkg(val_sig.bytes, sig_prefix, sig_exact)
            || !r.class_get_declared_fields || !r.field_cls || !r.field_get_type) {
        jni->DeleteLocalRef(val_cls);
        return;
    }

    jclass cur = val_cls;
    while (cur != nullptr) {
        JvmtiBuffer<char> cur_sig;
        if (runtime->GetClassSignature(cur, &cur_sig.bytes, nullptr) != JVMTI_ERROR_NONE
                || cur_sig.bytes == nullptr
                || is_system_or_engine_sig(cur_sig.bytes)) {
            jni->DeleteLocalRef(cur);
            break;
        }
        auto fields = static_cast<jobjectArray>(jni->CallObjectMethod(cur, r.class_get_declared_fields));
        clear_exc(jni);
        if (fields != nullptr) {
            const jsize fcount = jni->GetArrayLength(fields);
            for (jsize i = 0; i < fcount; ++i) {
                jobject fobj = jni->GetObjectArrayElement(fields, i);
                if (fobj == nullptr) continue;
                const jint mods = jni->CallIntMethod(fobj, r.field_get_modifiers);
                clear_exc(jni);
                if ((mods & 0x0008 /* Modifier.STATIC */) != 0) {
                    jni->DeleteLocalRef(fobj);
                    continue;
                }
                auto ftype = static_cast<jclass>(jni->CallObjectMethod(fobj, r.field_get_type));
                auto fname_j = static_cast<jstring>(jni->CallObjectMethod(fobj, r.field_get_name));
                clear_exc(jni);
                if (ftype != nullptr && fname_j != nullptr) {
                    JvmtiBuffer<char> ftype_sig;
                    const bool got_tsig = (runtime->GetClassSignature(ftype, &ftype_sig.bytes, nullptr)
                            == JVMTI_ERROR_NONE) && ftype_sig.bytes != nullptr;
                    const std::string fname = jstring_to_utf8(jni, fname_j);
                    if (got_tsig && !fname.empty()) {
                        jfieldID fid = jni->GetFieldID(cur, fname.c_str(), ftype_sig.bytes);
                        clear_exc(jni);
                        if (fid != nullptr) {
                            if (r.bool_primitive && jni->IsSameObject(ftype, r.bool_primitive) == JNI_TRUE) {
                                jni->SetBooleanField(val, fid, JNI_FALSE);
                            } else if (jni->CallBooleanMethod(ftype, r.class_is_primitive) == JNI_FALSE) {
                                jobject child = jni->GetObjectField(val, fid);
                                if (child != nullptr) {
                                    scrub_hidden_class_data_value(
                                            jni, runtime, r, child, sig_prefix, sig_exact, visited, depth + 1);
                                    jni->SetObjectField(val, fid, nullptr);
                                    jni->DeleteLocalRef(child);
                                }
                            }
                            clear_exc(jni);
                        }
                    }
                }
                if (ftype != nullptr) jni->DeleteLocalRef(ftype);
                if (fname_j != nullptr) jni->DeleteLocalRef(fname_j);
                jni->DeleteLocalRef(fobj);
            }
            jni->DeleteLocalRef(fields);
        }
        jclass super_cls = static_cast<jclass>(jni->CallObjectMethod(cur, r.class_get_superclass));
        clear_exc(jni);
        jni->DeleteLocalRef(cur);
        cur = super_cls;
    }
}

std::uint32_t sweep_class_value_maps(JNIEnv* jni, jvmtiEnv* runtime, jclass class_cls,
        const std::vector<jclass>& host_classes, jobject target_cls_obj,
        const std::string& sig_prefix, const std::string& sig_exact) {
    jfieldID cvm_fid = jni->GetFieldID(class_cls, "classValueMap", "Ljava/lang/ClassValue$ClassValueMap;");
    jclass cvm_cls = jni->FindClass("java/lang/ClassValue$ClassValueMap");
    jclass map_cls = jni->FindClass("java/util/Map");
    jclass map_entry_cls = jni->FindClass("java/util/Map$Entry");
    jclass set_cls = jni->FindClass("java/util/Set");
    jclass iter_cls = jni->FindClass("java/util/Iterator");
    jclass cv_entry_cls = jni->FindClass("java/lang/ClassValue$Entry");
    clear_exc(jni);
    if (!cvm_fid || !cvm_cls || !map_cls || !map_entry_cls || !set_cls || !iter_cls || !cv_entry_cls) {
        return 0;
    }
    jmethodID entry_set_mid = jni->GetMethodID(map_cls, "entrySet", "()Ljava/util/Set;");
    jmethodID set_iter_mid = jni->GetMethodID(set_cls, "iterator", "()Ljava/util/Iterator;");
    jmethodID iter_has_next_mid = jni->GetMethodID(iter_cls, "hasNext", "()Z");
    jmethodID iter_next_mid = jni->GetMethodID(iter_cls, "next", "()Ljava/lang/Object;");
    jmethodID map_entry_val_mid = jni->GetMethodID(map_entry_cls, "getValue", "()Ljava/lang/Object;");
    jfieldID cv_entry_val_fid = jni->GetFieldID(cv_entry_cls, "value", "Ljava/lang/Object;");
    jmethodID cv_or_null_mid = jni->GetMethodID(cv_entry_cls, "classValueOrNull", "()Ljava/lang/ClassValue;");
    jmethodID remove_entry_mid = jni->GetMethodID(cvm_cls, "removeEntry", "(Ljava/lang/ClassValue;)V");
    clear_exc(jni);
    if (!entry_set_mid || !set_iter_mid || !iter_has_next_mid || !iter_next_mid
            || !map_entry_val_mid || !cv_entry_val_fid || !cv_or_null_mid || !remove_entry_mid) {
        return 0;
    }

    jclass target_jcls = (target_cls_obj != nullptr && jni->IsInstanceOf(target_cls_obj, class_cls))
            ? static_cast<jclass>(target_cls_obj)
            : nullptr;

    std::uint32_t purged = 0;
    for (jclass host : host_classes) {
        if (host == nullptr) continue;
        jobject cvm = jni->GetObjectField(host, cvm_fid);
        clear_exc(jni);
        if (cvm == nullptr) continue;

        if (jni->PushLocalFrame(64) != JNI_OK) {
            clear_exc(jni);
            jni->DeleteLocalRef(cvm);
            continue;
        }
        std::vector<jobject> to_remove;
        if (jni->MonitorEnter(cvm) == JNI_OK) {
            jobject eset = jni->CallObjectMethod(cvm, entry_set_mid);
            jobject it = eset != nullptr ? jni->CallObjectMethod(eset, set_iter_mid) : nullptr;
            clear_exc(jni);
            while (it != nullptr && jni->CallBooleanMethod(it, iter_has_next_mid) == JNI_TRUE) {
                if (jni->ExceptionCheck()) {
                    jni->ExceptionClear();
                    break;
                }
                jobject me = jni->CallObjectMethod(it, iter_next_mid);
                if (jni->ExceptionCheck() || me == nullptr) {
                    clear_exc(jni);
                    break;
                }
                jobject cv_entry = jni->CallObjectMethod(me, map_entry_val_mid);
                clear_exc(jni);
                if (cv_entry != nullptr && jni->IsInstanceOf(cv_entry, cv_entry_cls)) {
                    jobject cv = jni->CallObjectMethod(cv_entry, cv_or_null_mid);
                    jobject entry_val = jni->GetObjectField(cv_entry, cv_entry_val_fid);
                    clear_exc(jni);
                    bool cv_match = false;
                    if (cv != nullptr) {
                        jclass cv_cls = jni->GetObjectClass(cv);
                        if (cv_cls != nullptr) {
                            JvmtiBuffer<char> cv_sig;
                            if (runtime->GetClassSignature(cv_cls, &cv_sig.bytes, nullptr) == JVMTI_ERROR_NONE) {
                                cv_match = sig_matches_pkg(cv_sig.bytes, sig_prefix, sig_exact);
                            }
                            jni->DeleteLocalRef(cv_cls);
                        }
                    }
                    bool val_match = false;
                    if (!cv_match && entry_val != nullptr) {
                        if (target_jcls != nullptr && jni->IsInstanceOf(entry_val, target_jcls) == JNI_TRUE) {
                            val_match = true;
                        } else {
                            jclass ev_cls = jni->GetObjectClass(entry_val);
                            if (ev_cls != nullptr) {
                                JvmtiBuffer<char> ev_sig;
                                if (runtime->GetClassSignature(ev_cls, &ev_sig.bytes, nullptr) == JVMTI_ERROR_NONE) {
                                    val_match = sig_matches_pkg(ev_sig.bytes, sig_prefix, sig_exact);
                                }
                                jni->DeleteLocalRef(ev_cls);
                            }
                        }
                    }
                    if (cv_match || val_match) {
                        jni->SetObjectField(cv_entry, cv_entry_val_fid, nullptr);
                        clear_exc(jni);
                        ++purged;
                        if (cv != nullptr) {
                            to_remove.push_back(cv);
                        }
                    } else if (cv != nullptr) {
                        jni->DeleteLocalRef(cv);
                    }
                    if (entry_val != nullptr) jni->DeleteLocalRef(entry_val);
                }
                if (cv_entry != nullptr) jni->DeleteLocalRef(cv_entry);
                jni->DeleteLocalRef(me);
            }
            for (jobject cv : to_remove) {
                jni->CallVoidMethod(cvm, remove_entry_mid, cv);
                clear_exc(jni);
            }
            jni->MonitorExit(cvm);
        }
        clear_exc(jni);
        jni->PopLocalFrame(nullptr);
        jni->DeleteLocalRef(cvm);
    }
    return purged;
}

std::uint32_t sweep_cleaners(JNIEnv* jni, jvmtiEnv* runtime, jobject noop_runnable,
        const std::string& sig_prefix, const std::string& sig_exact) {
    jclass factory_cls = jni->FindClass("jdk/internal/ref/CleanerFactory");
    jclass cleaner_cls = jni->FindClass("java/lang/ref/Cleaner");
    jclass impl_cls = jni->FindClass("jdk/internal/ref/CleanerImpl");
    jclass phantom_cls = jni->FindClass("jdk/internal/ref/PhantomCleanable");
    jclass cleanable_cls = jni->FindClass("java/lang/ref/Cleaner$Cleanable");
    clear_exc(jni);
    if (!factory_cls || !cleaner_cls || !impl_cls || !phantom_cls || !cleanable_cls) {
        return 0;
    }
    jmethodID cleaner_mid = jni->GetStaticMethodID(factory_cls, "cleaner", "()Ljava/lang/ref/Cleaner;");
    jfieldID impl_fid = jni->GetFieldID(cleaner_cls, "impl", "Ljdk/internal/ref/CleanerImpl;");
    jfieldID head_fid = jni->GetFieldID(impl_cls, "phantomCleanableList", "Ljdk/internal/ref/PhantomCleanable;");
    jfieldID next_fid = jni->GetFieldID(phantom_cls, "next", "Ljdk/internal/ref/PhantomCleanable;");
    jmethodID clean_mid = jni->GetMethodID(cleanable_cls, "clean", "()V");
    clear_exc(jni);
    if (!cleaner_mid || !impl_fid || !head_fid || !next_fid || !clean_mid) {
        return 0;
    }
    jobject cleaner = jni->CallStaticObjectMethod(factory_cls, cleaner_mid);
    clear_exc(jni);
    jobject impl = cleaner ? jni->GetObjectField(cleaner, impl_fid) : nullptr;
    clear_exc(jni);
    jobject head = impl ? jni->GetObjectField(impl, head_fid) : nullptr;
    clear_exc(jni);
    if (head == nullptr) return 0;

    std::vector<jobject> visited;
    visited.reserve(32);
    visited.push_back(head);
    jobject cur = jni->GetObjectField(head, next_fid);
    clear_exc(jni);

    std::uint32_t unlinked = 0;
    for (int steps = 0; steps < 2048 && cur != nullptr && jni->IsSameObject(cur, head) == JNI_FALSE; ++steps) {
        if (contains_same_obj(jni, visited, cur)) {
            break;
        }
        visited.push_back(cur);
        jobject next = jni->GetObjectField(cur, next_fid);
        clear_exc(jni);

        jclass node_cls = jni->GetObjectClass(cur);
        if (node_cls != nullptr) {
            jfieldID act_fid = jni->GetFieldID(node_cls, "action", "Ljava/lang/Runnable;");
            clear_exc(jni);
            if (act_fid != nullptr) {
                jobject act = jni->GetObjectField(cur, act_fid);
                clear_exc(jni);
                if (act != nullptr && (noop_runnable == nullptr || jni->IsSameObject(act, noop_runnable) == JNI_FALSE)) {
                    jclass act_cls = jni->GetObjectClass(act);
                    if (act_cls != nullptr) {
                        JvmtiBuffer<char> act_sig;
                        if (runtime->GetClassSignature(act_cls, &act_sig.bytes, nullptr) == JVMTI_ERROR_NONE
                                && sig_matches_pkg(act_sig.bytes, sig_prefix, sig_exact)) {
                            neutralize_runnable_if_foreign(jni, runtime, act);
                            if (noop_runnable != nullptr) {
                                jni->SetObjectField(cur, act_fid, noop_runnable);
                                clear_exc(jni);
                            }
                            if (jni->IsInstanceOf(cur, cleanable_cls) == JNI_TRUE) {
                                jni->CallVoidMethod(cur, clean_mid);
                                clear_exc(jni);
                            }
                            ++unlinked;
                        }
                        jni->DeleteLocalRef(act_cls);
                    }
                    jni->DeleteLocalRef(act);
                }
            }
            jni->DeleteLocalRef(node_cls);
        }
        cur = next;
    }
    return unlinked;
}

}  // namespace

jlong purge_hidden_and_lifecycle_state(JNIEnv* jni, jvmtiEnv* runtime,
        jobject pkg_str, jobject target_cls_obj, jobject noop_runnable, jlong mask) {
    if (jni == nullptr || runtime == nullptr || pkg_str == nullptr) {
        return 0;
    }
    std::string mod_pkg = jstring_to_utf8(jni, static_cast<jstring>(pkg_str));
    if (mod_pkg.empty()) {
        return 0;
    }
    while (!mod_pkg.empty() && mod_pkg.back() == '.') {
        mod_pkg.pop_back();
    }
    if (mod_pkg.empty()) {
        return 0;
    }
    std::string internal_pkg = mod_pkg;
    for (char& ch : internal_pkg) {
        if (ch == '.') ch = '/';
    }
    const std::string sig_prefix = "L" + internal_pkg + "/";
    const std::string sig_exact = "L" + internal_pkg + ";";
    if (is_system_or_engine_sig(sig_prefix.c_str())) {
        return 0;
    }

    if (jni->PushLocalFrame(128) != JNI_OK) {
        clear_exc(jni);
        return 0;
    }

    jclass class_cls = jni->FindClass("java/lang/Class");
    jmethodID is_hidden_mid = class_cls ? jni->GetMethodID(class_cls, "isHidden", "()Z") : nullptr;
    jfieldID class_data_fid = class_cls ? jni->GetFieldID(class_cls, "classData", "Ljava/lang/Object;") : nullptr;
    clear_exc(jni);

    std::uint32_t cv_purged = 0;
    std::uint32_t cleaner_purged = 0;
    std::uint32_t class_data_purged = 0;

    jint loaded_count = 0;
    JvmtiBuffer<jclass> loaded_classes;
    std::vector<jclass> cvm_hosts;
    std::vector<jclass> hidden_targets;
    if (class_cls != nullptr && ((mask & 5L) != 0)
            && runtime->GetLoadedClasses(&loaded_count, &loaded_classes.bytes) == JVMTI_ERROR_NONE
            && loaded_classes.bytes != nullptr) {
        jfieldID cvm_fid = (mask & 1L) != 0
                ? jni->GetFieldID(class_cls, "classValueMap", "Ljava/lang/ClassValue$ClassValueMap;")
                : nullptr;
        clear_exc(jni);
        for (jint i = 0; i < loaded_count; ++i) {
            jclass cls = loaded_classes.bytes[i];
            if (cls == nullptr) continue;
            if (cvm_fid != nullptr) {
                jobject cvm = jni->GetObjectField(cls, cvm_fid);
                clear_exc(jni);
                if (cvm != nullptr) {
                    jni->DeleteLocalRef(cvm);
                    cvm_hosts.push_back(cls);
                }
            }
            if ((mask & 4L) != 0 && is_hidden_mid != nullptr && class_data_fid != nullptr) {
                JvmtiBuffer<char> cls_sig;
                if (runtime->GetClassSignature(cls, &cls_sig.bytes, nullptr) == JVMTI_ERROR_NONE
                        && sig_matches_pkg(cls_sig.bytes, sig_prefix, sig_exact)
                        && jni->CallBooleanMethod(cls, is_hidden_mid) == JNI_TRUE) {
                    hidden_targets.push_back(cls);
                }
                clear_exc(jni);
            }
        }
    }

    if ((mask & 1L) != 0 && class_cls != nullptr && !cvm_hosts.empty()) {
        cv_purged = sweep_class_value_maps(
                jni, runtime, class_cls, cvm_hosts, target_cls_obj, sig_prefix, sig_exact);
    }

    if ((mask & 2L) != 0) {
        if (jni->PushLocalFrame(128) == JNI_OK) {
            cleaner_purged = sweep_cleaners(jni, runtime, noop_runnable, sig_prefix, sig_exact);
            clear_exc(jni);
            jni->PopLocalFrame(nullptr);
        } else {
            clear_exc(jni);
        }
    }

    if ((mask & 4L) != 0 && class_data_fid != nullptr && !hidden_targets.empty()) {
        ScrubRefs scrub_refs{};
        if (init_scrub_refs(jni, scrub_refs)) {
            for (jclass hcls : hidden_targets) {
                if (jni->PushLocalFrame(128) != JNI_OK) {
                    clear_exc(jni);
                    continue;
                }
                jobject data = jni->GetObjectField(hcls, class_data_fid);
                clear_exc(jni);
                if (data != nullptr) {
                    std::vector<jobject> visited;
                    visited.reserve(16);
                    scrub_hidden_class_data_value(
                            jni, runtime, scrub_refs, data, sig_prefix, sig_exact, visited, 0);
                    jni->SetObjectField(hcls, class_data_fid, nullptr);
                    clear_exc(jni);
                    ++class_data_purged;
                }
                jni->PopLocalFrame(nullptr);
            }
        }
    }

    jni->PopLocalFrame(nullptr);
    const std::uint64_t packed =
            ((static_cast<std::uint64_t>(cv_purged) & 0xFFFFULL) << 32)
            | ((static_cast<std::uint64_t>(cleaner_purged) & 0xFFFFULL) << 16)
            | (static_cast<std::uint64_t>(class_data_purged) & 0xFFFFULL);
    return static_cast<jlong>(packed);
}

jlong plant_honeypot_field(JNIEnv* jni, jobject owner_or_cls,
        jobject field_obj, jobject replacement, jlong is_static) {
    if (jni == nullptr || owner_or_cls == nullptr || field_obj == nullptr) {
        return 0;
    }
    jfieldID fid = jni->FromReflectedField(field_obj);
    clear_exc(jni);
    if (fid == nullptr) {
        return 0;
    }
    if (is_static != 0) {
        jclass class_cls = jni->FindClass("java/lang/Class");
        clear_exc(jni);
        if (class_cls == nullptr || jni->IsInstanceOf(owner_or_cls, class_cls) == JNI_FALSE) {
            if (class_cls != nullptr) jni->DeleteLocalRef(class_cls);
            return 0;
        }
        jni->DeleteLocalRef(class_cls);
        jni->SetStaticObjectField(static_cast<jclass>(owner_or_cls), fid, replacement);
    } else {
        jni->SetObjectField(owner_or_cls, fid, replacement);
    }
    if (jni->ExceptionCheck()) {
        jni->ExceptionClear();
        return 0;
    }
    return 1;
}

namespace {

bool is_protected_engine_thread_name(const char* name) {
    if (name == nullptr || name[0] == '\0') return false;
    static constexpr const char* kKeepPrefixes[] = {
            "Render thread",
            "Server thread",
            "main",
            "Reference Handler",
            "Finalizer",
            "Signal Dispatcher",
            "Common-Cleaner",
            "Attach Listener",
            "Notification Thread",
            "Netty",
            "Worker-Main",
            "IO-Worker",
            "Sound engine",
            "Chunk",
            "modloading-worker",
            "ForkJoinPool",
            "LWJGL",
            "Server console",
            "Server Watchdog",
            "User Authenticator",
    };
    for (const char* p : kKeepPrefixes) {
        if (std::strncmp(name, p, std::strlen(p)) == 0) {
            return true;
        }
    }
    return false;
}

bool is_critical_waiter_name(const char* name) {
    if (name == nullptr) return false;
    return std::strncmp(name, "Render thread", 13) == 0
            || std::strncmp(name, "Server thread", 13) == 0;
}

struct MonitorHoldRecord {
    jlong thread_hash{0};
    ULONGLONG first_seen_ms{0};
    ULONGLONG last_seen_ms{0};
};

std::mutex monitor_hold_mutex;
std::vector<MonitorHoldRecord> monitor_holds;

}  // namespace

jlong audit_object_monitor_lockout(JNIEnv* jni, jvmtiEnv* runtime, jobject target_obj, jlong mode) {
    if (jni == nullptr || runtime == nullptr || target_obj == nullptr) {
        return 0;
    }
    jvmtiMonitorUsage usage{};
    if (runtime->GetObjectMonitorUsage(target_obj, &usage) != JVMTI_ERROR_NONE) {
        clear_exc(jni);
        return 0;
    }

    auto cleanup_usage = [&]() {
        if (usage.owner != nullptr) {
            jni->DeleteLocalRef(usage.owner);
            usage.owner = nullptr;
        }
        if (usage.waiters != nullptr) {
            for (jint i = 0; i < usage.waiter_count; ++i) {
                if (usage.waiters[i] != nullptr) jni->DeleteLocalRef(usage.waiters[i]);
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(usage.waiters));
            usage.waiters = nullptr;
        }
        if (usage.notify_waiters != nullptr) {
            for (jint i = 0; i < usage.notify_waiter_count; ++i) {
                if (usage.notify_waiters[i] != nullptr) jni->DeleteLocalRef(usage.notify_waiters[i]);
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(usage.notify_waiters));
            usage.notify_waiters = nullptr;
        }
    };

    if (mode == 0) {
        const jlong packed = (static_cast<jlong>(usage.waiter_count) << 16)
                | (usage.owner != nullptr ? 1LL : 0LL);
        cleanup_usage();
        return packed;
    }

    if (usage.owner == nullptr || usage.waiter_count <= 0) {
        cleanup_usage();
        return 0;
    }

    jthread self_thr = nullptr;
    if (runtime->GetCurrentThread(&self_thr) == JVMTI_ERROR_NONE && self_thr != nullptr) {
        const bool same_as_self = (jni->IsSameObject(usage.owner, self_thr) == JNI_TRUE);
        jni->DeleteLocalRef(self_thr);
        if (same_as_self) {
            cleanup_usage();
            return 0;
        }
    }

    jvmtiThreadInfo owner_info{};
    bool protected_owner = false;
    std::string owner_name;
    if (runtime->GetThreadInfo(usage.owner, &owner_info) == JVMTI_ERROR_NONE) {
        if (owner_info.name != nullptr) {
            owner_name = owner_info.name;
            protected_owner = is_protected_engine_thread_name(owner_info.name);
            runtime->Deallocate(reinterpret_cast<unsigned char*>(owner_info.name));
        }
        if (owner_info.thread_group != nullptr) jni->DeleteLocalRef(owner_info.thread_group);
        if (owner_info.context_class_loader != nullptr) jni->DeleteLocalRef(owner_info.context_class_loader);
    }
    if (protected_owner) {
        cleanup_usage();
        return 0;
    }

    bool blocks_critical_waiter = false;
    for (jint i = 0; i < usage.waiter_count && usage.waiters != nullptr; ++i) {
        if (usage.waiters[i] == nullptr) continue;
        jvmtiThreadInfo winfo{};
        if (runtime->GetThreadInfo(usage.waiters[i], &winfo) == JVMTI_ERROR_NONE) {
            if (winfo.name != nullptr) {
                if (is_critical_waiter_name(winfo.name)) {
                    blocks_critical_waiter = true;
                }
                runtime->Deallocate(reinterpret_cast<unsigned char*>(winfo.name));
            }
            if (winfo.thread_group != nullptr) jni->DeleteLocalRef(winfo.thread_group);
            if (winfo.context_class_loader != nullptr) jni->DeleteLocalRef(winfo.context_class_loader);
        }
        if (blocks_critical_waiter) break;
    }

    bool should_intervene = (mode == 2);
    if (!should_intervene && mode == 1) {
        jlong key_hash = 0;
        if (!owner_name.empty()) {
            for (unsigned char c : owner_name) {
                key_hash = key_hash * 131LL + static_cast<jlong>(c);
            }
        }
        jint obj_hash = 0;
        if (runtime->GetObjectHashCode(target_obj, &obj_hash) == JVMTI_ERROR_NONE) {
            key_hash = (key_hash * 1315423911LL) ^ static_cast<jlong>(obj_hash);
        }
        const ULONGLONG now = GetTickCount64();
        std::lock_guard<std::mutex> lock(monitor_hold_mutex);
        for (std::size_t i = 0; i < monitor_holds.size();) {
            if ((now - monitor_holds[i].last_seen_ms) > 30000ULL) {
                monitor_holds.erase(monitor_holds.begin() + static_cast<std::ptrdiff_t>(i));
            } else {
                ++i;
            }
        }
        MonitorHoldRecord* rec = nullptr;
        for (auto& e : monitor_holds) {
            if (e.thread_hash == key_hash) {
                rec = &e;
                break;
            }
        }
        if (rec == nullptr) {
            if (monitor_holds.size() >= 64) {
                monitor_holds.erase(monitor_holds.begin());
            }
            monitor_holds.push_back(MonitorHoldRecord{key_hash, now, now});
        } else if ((now - rec->last_seen_ms) > 3500ULL) {
            // Non-continuous hold (gap > 3.5s between polls): restart timer to avoid false-positive kills.
            rec->first_seen_ms = now;
            rec->last_seen_ms = now;
        } else {
            rec->last_seen_ms = now;
            if ((now - rec->first_seen_ms) >= (blocks_critical_waiter ? 1400ULL : 2800ULL)) {
                should_intervene = true;
                rec->first_seen_ms = now;
            }
        }
    }

    jlong result = 0;
    if (should_intervene) {
        const jlong res = intervene_java_thread(jni, runtime, usage.owner, 1);
        if (res > 0) {
            monitor_deadlocks_broken.fetch_add(1U, std::memory_order_relaxed);
            result = 1;
        }
    }
    cleanup_usage();
    return result;
}

}  // namespace noc::stealth::internal
