#include <jni.h>
#include <jvmti.h>
#include <windows.h>
#include "noc/reflective_pe.hpp"

#include <atomic>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <vector>

namespace {

JavaVM* stage1_vm = nullptr;
HMODULE stage1_module = nullptr;
std::mutex boot_mutex;
std::mutex agent_mutex;
std::atomic<bool> core_booted{false};
std::atomic<bool> agent_onload_active{false};
std::atomic<bool> agent_triggered{false};
jvmtiEnv* agent_jvmti = nullptr;
jmethodID bp_discoverer_mid = nullptr;
jmethodID bp_window_mid = nullptr;

void clear_exception(JNIEnv* jni) {
    if (jni != nullptr && jni->ExceptionCheck()) {
        jni->ExceptionClear();
    }
}

jint JNICALL boot_core(JNIEnv* jni, jclass early_bridge, jbyteArray core_bytes, jboolean wipe_headers) {
    if (stage1_vm == nullptr || jni == nullptr || core_bytes == nullptr) return -1;
    std::lock_guard<std::mutex> lock(boot_mutex);
    if (core_booted.load(std::memory_order_acquire)) return 0;

    const jsize len = jni->GetArrayLength(core_bytes);
    if (len < 1024) return -2;

    try {
        std::vector<unsigned char> buf(static_cast<std::size_t>(len));
        jni->GetByteArrayRegion(core_bytes, 0, len, reinterpret_cast<jbyte*>(buf.data()));
        if (jni->ExceptionCheck()) {
            jni->ExceptionClear();
            return -3;
        }

        noc::loader::MappedImage mapped;
        if (!noc::loader::map_pe_image(buf.data(), buf.size(), mapped)) {
            SecureZeroMemory(buf.data(), buf.size());
            return -4;
        }
        SecureZeroMemory(buf.data(), buf.size());

        using CoreEntryFn = jint(JNICALL*)(JavaVM*, JNIEnv*, jclass);
        auto entry = reinterpret_cast<CoreEntryFn>(noc::loader::resolve_mapped_export(mapped, "NocCore_Entry"));
        if (entry == nullptr) {
            noc::loader::unmap_pe_image(mapped);
            return -5;
        }
        const jint result = entry(stage1_vm, jni, early_bridge);
        if (result != 0) {
            noc::loader::unmap_pe_image(mapped);
            return result;
        }
        if (wipe_headers != JNI_FALSE) {
            noc::loader::scrub_pe_metadata(mapped);
        }
        core_booted.store(true, std::memory_order_release);
        return 0;
    } catch (...) {
        return -9;
    }
}

jobjectArray JNICALL command_line_args(JNIEnv* jni, jclass) {
    if (jni == nullptr) return nullptr;
    using CmdLineToArgvWFn = LPWSTR*(WINAPI*)(LPCWSTR, int*);
    HMODULE shell32 = GetModuleHandleW(L"shell32.dll");
    if (shell32 == nullptr) {
        shell32 = LoadLibraryW(L"shell32.dll");
    }
    if (shell32 == nullptr) return nullptr;
    auto parse_argv = reinterpret_cast<CmdLineToArgvWFn>(GetProcAddress(shell32, "CommandLineToArgvW"));
    if (parse_argv == nullptr) return nullptr;
    int argc = 0;
    LPWSTR* argv = parse_argv(GetCommandLineW(), &argc);
    if (argv == nullptr || argc <= 0) {
        if (argv != nullptr) LocalFree(argv);
        return nullptr;
    }
    jclass str_cls = jni->FindClass("java/lang/String");
    if (str_cls == nullptr || jni->ExceptionCheck()) {
        clear_exception(jni);
        LocalFree(argv);
        return nullptr;
    }
    jobjectArray out = jni->NewObjectArray(argc, str_cls, nullptr);
    jni->DeleteLocalRef(str_cls);
    if (out == nullptr || jni->ExceptionCheck()) {
        clear_exception(jni);
        LocalFree(argv);
        return nullptr;
    }
    for (int i = 0; i < argc; ++i) {
        const wchar_t* arg = argv[i] != nullptr ? argv[i] : L"";
        jstring jstr = jni->NewString(reinterpret_cast<const jchar*>(arg), static_cast<jsize>(std::wcslen(arg)));
        if (jstr == nullptr || jni->ExceptionCheck()) {
            clear_exception(jni);
            jni->DeleteLocalRef(out);
            LocalFree(argv);
            return nullptr;
        }
        jni->SetObjectArrayElement(out, i, jstr);
        jni->DeleteLocalRef(jstr);
        if (jni->ExceptionCheck()) {
            clear_exception(jni);
            jni->DeleteLocalRef(out);
            LocalFree(argv);
            return nullptr;
        }
    }
    LocalFree(argv);
    return out;
}

jstring JNICALL stage1_agent_info(JNIEnv* jni, jclass, jboolean dispose_env) {
    if (jni == nullptr || !agent_onload_active.load(std::memory_order_acquire)) {
        return nullptr;
    }
    if (dispose_env != JNI_FALSE) {
        jvmtiEnv* env_to_dispose = nullptr;
        {
            std::lock_guard<std::mutex> lock(agent_mutex);
            env_to_dispose = agent_jvmti;
            agent_jvmti = nullptr;
        }
        if (env_to_dispose != nullptr) {
            env_to_dispose->DisposeEnvironment();
        }
    }
    if (stage1_module != nullptr) {
        std::vector<wchar_t> path(1024, L'\0');
        DWORD len = GetModuleFileNameW(stage1_module, path.data(), static_cast<DWORD>(path.size()));
        if (len >= path.size() && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            path.assign(32768, L'\0');
            len = GetModuleFileNameW(stage1_module, path.data(), static_cast<DWORD>(path.size()));
        }
        if (len > 0 && len < path.size()) {
            return jni->NewString(reinterpret_cast<const jchar*>(path.data()), static_cast<jsize>(len));
        }
    }
    return jni->NewStringUTF("agent");
}

jboolean JNICALL bind_relaunch_child(JNIEnv*, jclass, jlong pid) {
    if (pid <= 0) return JNI_FALSE;
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job == nullptr) return JNI_FALSE;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info))) {
        CloseHandle(job);
        return JNI_FALSE;
    }
    HANDLE proc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, static_cast<DWORD>(pid));
    if (proc == nullptr) {
        CloseHandle(job);
        return JNI_FALSE;
    }
    const BOOL ok = AssignProcessToJobObject(job, proc);
    CloseHandle(proc);
    if (!ok) {
        CloseHandle(job);
        return JNI_FALSE;
    }
    // Intentionally kept open for parent lifetime so killing parent terminates the relaunched child tree.
    return JNI_TRUE;
}

bool register_stage1_natives(JNIEnv* jni, jclass anchor) {
    if (jni == nullptr || anchor == nullptr) return false;
    JNINativeMethod methods[] = {
        {const_cast<char*>("bootCore"), const_cast<char*>("([BZ)I"), reinterpret_cast<void*>(boot_core)},
        {const_cast<char*>("commandLineArgs"), const_cast<char*>("()[Ljava/lang/String;"), reinterpret_cast<void*>(command_line_args)},
        {const_cast<char*>("stage1AgentInfo"), const_cast<char*>("(Z)Ljava/lang/String;"), reinterpret_cast<void*>(stage1_agent_info)},
        {const_cast<char*>("bindRelaunchChild"), const_cast<char*>("(J)Z"), reinterpret_cast<void*>(bind_relaunch_child)},
    };
    const jint status = jni->RegisterNatives(anchor, methods, sizeof(methods) / sizeof(methods[0]));
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    return status == JNI_OK;
}

jobject resolve_game_dir(JNIEnv* jni) {
    jclass fml_paths = jni->FindClass("net/minecraftforge/fml/loading/FMLPaths");
    if (fml_paths != nullptr && !jni->ExceptionCheck()) {
        jfieldID gamedir_fid = jni->GetStaticFieldID(fml_paths, "GAMEDIR", "Lnet/minecraftforge/fml/loading/FMLPaths;");
        jmethodID get_mid = gamedir_fid != nullptr ? jni->GetMethodID(fml_paths, "get", "()Ljava/nio/file/Path;") : nullptr;
        if (get_mid != nullptr && !jni->ExceptionCheck()) {
            jobject enum_val = jni->GetStaticObjectField(fml_paths, gamedir_fid);
            if (enum_val != nullptr && !jni->ExceptionCheck()) {
                jobject path = jni->CallObjectMethod(enum_val, get_mid);
                jni->DeleteLocalRef(enum_val);
                if (path != nullptr && !jni->ExceptionCheck()) {
                    jni->DeleteLocalRef(fml_paths);
                    return path;
                }
            }
        }
    }
    clear_exception(jni);
    if (fml_paths != nullptr) jni->DeleteLocalRef(fml_paths);

    jclass paths_cls = jni->FindClass("java/nio/file/Paths");
    if (paths_cls != nullptr && !jni->ExceptionCheck()) {
        jmethodID get_mid = jni->GetStaticMethodID(paths_cls, "get", "(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;");
        jclass str_cls = jni->FindClass("java/lang/String");
        if (get_mid != nullptr && str_cls != nullptr && !jni->ExceptionCheck()) {
            jstring empty = jni->NewStringUTF("");
            jobjectArray empty_arr = jni->NewObjectArray(0, str_cls, nullptr);
            jobject cwd = empty != nullptr && empty_arr != nullptr
                    ? jni->CallStaticObjectMethod(paths_cls, get_mid, empty, empty_arr) : nullptr;
            if (empty != nullptr) jni->DeleteLocalRef(empty);
            if (empty_arr != nullptr) jni->DeleteLocalRef(empty_arr);
            if (str_cls != nullptr) jni->DeleteLocalRef(str_cls);
            if (cwd != nullptr && !jni->ExceptionCheck()) {
                jclass path_cls = jni->FindClass("java/nio/file/Path");
                jmethodID abs_mid = path_cls != nullptr ? jni->GetMethodID(path_cls, "toAbsolutePath", "()Ljava/nio/file/Path;") : nullptr;
                jmethodID norm_mid = path_cls != nullptr ? jni->GetMethodID(path_cls, "normalize", "()Ljava/nio/file/Path;") : nullptr;
                jobject abs = abs_mid != nullptr ? jni->CallObjectMethod(cwd, abs_mid) : nullptr;
                jni->DeleteLocalRef(cwd);
                jobject norm = abs != nullptr && norm_mid != nullptr ? jni->CallObjectMethod(abs, norm_mid) : abs;
                if (norm != abs && abs != nullptr) jni->DeleteLocalRef(abs);
                if (path_cls != nullptr) jni->DeleteLocalRef(path_cls);
                jni->DeleteLocalRef(paths_cls);
                if (norm != nullptr && !jni->ExceptionCheck()) return norm;
            }
            if (cwd != nullptr) jni->DeleteLocalRef(cwd);
        } else if (str_cls != nullptr) {
            jni->DeleteLocalRef(str_cls);
        }
    }
    clear_exception(jni);
    if (paths_cls != nullptr) jni->DeleteLocalRef(paths_cls);
    return nullptr;
}

jclass resolve_early_bridge(JNIEnv* jni) {
    if (jni->PushLocalFrame(32) != JNI_OK) return nullptr;
    jclass result = nullptr;

    jclass launcher_cls = jni->FindClass("cpw/mods/modlauncher/Launcher");
    jfieldID inst_fid = launcher_cls != nullptr ? jni->GetStaticFieldID(launcher_cls, "INSTANCE", "Lcpw/mods/modlauncher/Launcher;") : nullptr;
    jmethodID find_lm_mid = launcher_cls != nullptr ? jni->GetMethodID(launcher_cls, "findLayerManager", "()Ljava/util/Optional;") : nullptr;
    jobject launcher = inst_fid != nullptr ? jni->GetStaticObjectField(launcher_cls, inst_fid) : nullptr;
    jobject opt_lm = (launcher != nullptr && find_lm_mid != nullptr) ? jni->CallObjectMethod(launcher, find_lm_mid) : nullptr;

    jclass opt_cls = jni->FindClass("java/util/Optional");
    jmethodID or_else_mid = opt_cls != nullptr ? jni->GetMethodID(opt_cls, "orElse", "(Ljava/lang/Object;)Ljava/lang/Object;") : nullptr;
    jobject layer_mgr = (opt_lm != nullptr && or_else_mid != nullptr) ? jni->CallObjectMethod(opt_lm, or_else_mid, nullptr) : nullptr;

    jclass lm_cls = jni->FindClass("cpw/mods/modlauncher/api/IModuleLayerManager");
    jclass layer_cls = jni->FindClass("cpw/mods/modlauncher/api/IModuleLayerManager$Layer");
    jfieldID svc_fid = layer_cls != nullptr ? jni->GetStaticFieldID(layer_cls, "SERVICE", "Lcpw/mods/modlauncher/api/IModuleLayerManager$Layer;") : nullptr;
    jobject svc_enum = svc_fid != nullptr ? jni->GetStaticObjectField(layer_cls, svc_fid) : nullptr;
    jmethodID get_layer_mid = lm_cls != nullptr ? jni->GetMethodID(lm_cls, "getLayer", "(Lcpw/mods/modlauncher/api/IModuleLayerManager$Layer;)Ljava/util/Optional;") : nullptr;
    jobject opt_layer = (layer_mgr != nullptr && svc_enum != nullptr && get_layer_mid != nullptr)
            ? jni->CallObjectMethod(layer_mgr, get_layer_mid, svc_enum) : nullptr;
    jobject service_layer = (opt_layer != nullptr && or_else_mid != nullptr)
            ? jni->CallObjectMethod(opt_layer, or_else_mid, nullptr) : nullptr;

    if (service_layer != nullptr && !jni->ExceptionCheck()) {
        jclass ml_cls = jni->FindClass("java/lang/ModuleLayer");
        jclass set_cls = jni->FindClass("java/util/Set");
        jclass it_cls = jni->FindClass("java/util/Iterator");
        jclass mod_cls = jni->FindClass("java/lang/Module");
        jclass cls_cls = jni->FindClass("java/lang/Class");
        jmethodID mods_mid = ml_cls != nullptr ? jni->GetMethodID(ml_cls, "modules", "()Ljava/util/Set;") : nullptr;
        jmethodID iter_mid = set_cls != nullptr ? jni->GetMethodID(set_cls, "iterator", "()Ljava/util/Iterator;") : nullptr;
        jmethodID has_next_mid = it_cls != nullptr ? jni->GetMethodID(it_cls, "hasNext", "()Z") : nullptr;
        jmethodID next_mid = it_cls != nullptr ? jni->GetMethodID(it_cls, "next", "()Ljava/lang/Object;") : nullptr;
        jmethodID get_cl_mid = mod_cls != nullptr ? jni->GetMethodID(mod_cls, "getClassLoader", "()Ljava/lang/ClassLoader;") : nullptr;
        jmethodID for_name_mid = cls_cls != nullptr ? jni->GetStaticMethodID(cls_cls, "forName", "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;") : nullptr;

        jobject mods_set = mods_mid != nullptr ? jni->CallObjectMethod(service_layer, mods_mid) : nullptr;
        jobject iter = (mods_set != nullptr && iter_mid != nullptr) ? jni->CallObjectMethod(mods_set, iter_mid) : nullptr;
        jstring target_name = jni->NewStringUTF("scorn.noc.launch.EarlyBridge");

        if (iter != nullptr && target_name != nullptr && has_next_mid != nullptr && next_mid != nullptr
                && get_cl_mid != nullptr && for_name_mid != nullptr && !jni->ExceptionCheck()) {
            jobject last_loader = nullptr;
            while (jni->CallBooleanMethod(iter, has_next_mid) == JNI_TRUE && !jni->ExceptionCheck()) {
                jobject mod = jni->CallObjectMethod(iter, next_mid);
                if (mod == nullptr || jni->ExceptionCheck()) {
                    clear_exception(jni);
                    break;
                }
                jobject cl = jni->CallObjectMethod(mod, get_cl_mid);
                jni->DeleteLocalRef(mod);
                if (cl == nullptr || jni->ExceptionCheck()) {
                    clear_exception(jni);
                    continue;
                }
                if (last_loader != nullptr && jni->IsSameObject(cl, last_loader)) {
                    jni->DeleteLocalRef(cl);
                    continue;
                }
                if (last_loader != nullptr) jni->DeleteLocalRef(last_loader);
                last_loader = cl;
                auto found = static_cast<jclass>(jni->CallStaticObjectMethod(cls_cls, for_name_mid, target_name, JNI_TRUE, cl));
                if (found != nullptr && !jni->ExceptionCheck()) {
                    result = found;
                    break;
                }
                clear_exception(jni);
            }
            if (last_loader != nullptr) jni->DeleteLocalRef(last_loader);
        }
    }
    clear_exception(jni);
    return static_cast<jclass>(jni->PopLocalFrame(result));
}

void JNICALL on_agent_class_prepare(jvmtiEnv* jvmti, JNIEnv* jni, jthread, jclass klass) {
    if (jvmti == nullptr || jni == nullptr || klass == nullptr || agent_triggered.load(std::memory_order_acquire)) {
        return;
    }
    char* sig = nullptr;
    if (jvmti->GetClassSignature(klass, &sig, nullptr) != JVMTI_ERROR_NONE || sig == nullptr) {
        return;
    }
    if (std::strcmp(sig, "Lnet/minecraftforge/fml/loading/ModDirTransformerDiscoverer;") == 0) {
        jmethodID mid = jni->GetMethodID(klass, "earlyInitialization", "(Ljava/lang/String;[Ljava/lang/String;)V");
        clear_exception(jni);
        if (mid != nullptr && jvmti->SetBreakpoint(mid, 0) == JVMTI_ERROR_NONE) {
            std::lock_guard<std::mutex> lock(agent_mutex);
            bp_discoverer_mid = mid;
        }
    } else if (std::strcmp(sig, "Lnet/minecraftforge/fml/loading/ImmediateWindowHandler;") == 0) {
        jmethodID mid = jni->GetStaticMethodID(klass, "load", "(Ljava/lang/String;[Ljava/lang/String;)V");
        clear_exception(jni);
        if (mid != nullptr && jvmti->SetBreakpoint(mid, 0) == JVMTI_ERROR_NONE) {
            std::lock_guard<std::mutex> lock(agent_mutex);
            bp_window_mid = mid;
        }
    }
    jvmti->Deallocate(reinterpret_cast<unsigned char*>(sig));
}

void JNICALL on_agent_breakpoint(jvmtiEnv* jvmti, JNIEnv* jni, jthread, jmethodID, jlocation) {
    if (agent_triggered.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(agent_mutex);
        if (bp_discoverer_mid != nullptr) {
            jvmti->ClearBreakpoint(bp_discoverer_mid, 0);
            bp_discoverer_mid = nullptr;
        }
        if (bp_window_mid != nullptr) {
            jvmti->ClearBreakpoint(bp_window_mid, 0);
            bp_window_mid = nullptr;
        }
    }
    jvmti->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_BREAKPOINT, nullptr);
    jvmti->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_PREPARE, nullptr);
    jvmtiEventCallbacks empty{};
    jvmti->SetEventCallbacks(&empty, sizeof(empty));
    jvmtiCapabilities caps{};
    caps.can_generate_breakpoint_events = 1;
    jvmti->RelinquishCapabilities(&caps);

    if (jni == nullptr) return;
    jclass early_bridge = resolve_early_bridge(jni);
    if (early_bridge == nullptr) return;
    if (!register_stage1_natives(jni, early_bridge)) {
        jni->DeleteLocalRef(early_bridge);
        return;
    }
    jobject game_dir = resolve_game_dir(jni);
    if (game_dir != nullptr) {
        jmethodID init_mid = jni->GetStaticMethodID(early_bridge, "initialize", "(Ljava/nio/file/Path;Ljava/lang/String;)V");
        jstring source = jni->NewStringUTF("agent-onload");
        if (init_mid != nullptr && source != nullptr && !jni->ExceptionCheck()) {
            jni->CallStaticVoidMethod(early_bridge, init_mid, game_dir, source);
        }
        if (source != nullptr) jni->DeleteLocalRef(source);
        jni->DeleteLocalRef(game_dir);
    }
    clear_exception(jni);
    jni->DeleteLocalRef(early_bridge);
}

}  // namespace

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        stage1_module = hinst;
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}

extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm, char*, void*) {
    if (vm == nullptr) return JNI_ERR;
    stage1_vm = vm;
    jvmtiEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JVMTI_VERSION_1_2) != JNI_OK || env == nullptr) {
        return JNI_OK;
    }
    jvmtiCapabilities caps{};
    caps.can_generate_breakpoint_events = 1;
    if (env->AddCapabilities(&caps) != JVMTI_ERROR_NONE) {
        env->DisposeEnvironment();
        return JNI_OK;
    }
    jvmtiEventCallbacks callbacks{};
    callbacks.ClassPrepare = on_agent_class_prepare;
    callbacks.Breakpoint = on_agent_breakpoint;
    if (env->SetEventCallbacks(&callbacks, sizeof(callbacks)) != JVMTI_ERROR_NONE
            || env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_PREPARE, nullptr) != JVMTI_ERROR_NONE
            || env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_BREAKPOINT, nullptr) != JVMTI_ERROR_NONE) {
        env->DisposeEnvironment();
        return JNI_OK;
    }
    {
        std::lock_guard<std::mutex> lock(agent_mutex);
        agent_jvmti = env;
    }
    agent_onload_active.store(true, std::memory_order_release);
    return JNI_OK;
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* jni = nullptr;
    if (vm == nullptr || vm->GetEnv(reinterpret_cast<void**>(&jni), JNI_VERSION_1_8) != JNI_OK || jni == nullptr) {
        return JNI_ERR;
    }
    jclass anchor = jni->FindClass("scorn/noc/launch/EarlyBridge");
    if (anchor == nullptr) return JNI_ERR;
    const bool ok = register_stage1_natives(jni, anchor);
    jni->DeleteLocalRef(anchor);
    if (!ok) return JNI_ERR;
    stage1_vm = vm;
    return JNI_VERSION_1_8;
}
