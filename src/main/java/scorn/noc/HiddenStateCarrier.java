package scorn.noc;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Cloaks runtime state objects inside zero-field hidden classes via {@code Class.classData}
 * so sensitive backing structures are absent from declared fields, {@code Class.forName},
 * {@code ClassFileLoadHook}, and {@code retransformClasses}.
 */
final class HiddenStateCarrier<T> {
    private static final byte[] SLOT_BYTES = buildSlotBytes("scorn/noc/HiddenVaultSlot");
    private static final Set<Class<?>> STRONG_HIDDEN_CLASSES = ConcurrentHashMap.newKeySet();
    private static final Set<Class<?>> WEAK_HIDDEN_CLASSES =
            Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));
    private static final AtomicInteger ARMED_COUNT = new AtomicInteger();
    private static final AtomicBoolean TELEMETRY_RECORDED = new AtomicBoolean();

    private final MethodHandle reader;
    private final Class<?> hiddenClass;
    private final T fallback;

    private HiddenStateCarrier(MethodHandle reader, Class<?> hiddenClass, T fallback) {
        this.reader = reader;
        this.hiddenClass = hiddenClass;
        this.fallback = fallback;
    }

    static <T> HiddenStateCarrier<T> ofStrong(T state) {
        return create(state, true);
    }

    static <T> HiddenStateCarrier<T> ofWeak(T state) {
        return create(state, false);
    }

    private static <T> HiddenStateCarrier<T> create(T state, boolean strong) {
        try {
            MethodHandles.Lookup lookup = MethodHandles.lookup();
            MethodHandles.Lookup defined = strong
                    ? lookup.defineHiddenClassWithClassData(
                            SLOT_BYTES, state, true, MethodHandles.Lookup.ClassOption.STRONG)
                    : lookup.defineHiddenClassWithClassData(SLOT_BYTES, state, true);
            Class<?> cls = defined.lookupClass();
            MethodHandle mh = defined.findStatic(cls, "read", MethodType.methodType(Object.class));
            if (strong) {
                STRONG_HIDDEN_CLASSES.add(cls);
            } else {
                WEAK_HIDDEN_CLASSES.add(cls);
            }
            ARMED_COUNT.incrementAndGet();
            return new HiddenStateCarrier<>(mh, cls, null);
        } catch (Throwable ignored) {
            return new HiddenStateCarrier<>(null, null, state);
        }
    }

    @SuppressWarnings("unchecked")
    T get() {
        if (reader != null) {
            try {
                return (T) reader.invokeExact();
            } catch (RuntimeException | Error fatal) {
                throw fatal;
            } catch (Throwable failure) {
                throw new IllegalStateException("Hidden state carrier invocation failed", failure);
            }
        }
        return fallback;
    }

    boolean isHiddenBacked() {
        return reader != null && hiddenClass != null && hiddenClass.isHidden();
    }

    Class<?> carrierClass() {
        return hiddenClass;
    }

    static Class<?> defineStrongHiddenClass(byte[] bytecode) throws IllegalAccessException {
        if (!StealthReflection.isInternalNocturneCaller()) {
            throw new SecurityException("Nocturne hidden class definition denied");
        }
        if (net.minecraftforge.fml.loading.FMLEnvironment.production) {
            Class<?> caller = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
                    .walk(frames -> frames
                            .map(StackWalker.StackFrame::getDeclaringClass)
                            .filter(c -> c != HiddenStateCarrier.class)
                            .findFirst()
                            .orElse(null));
            if (caller != NativeBridge.class) {
                throw new SecurityException("Nocturne hidden class definition denied");
            }
        }
        if (bytecode == null || bytecode.length < 16) {
            return null;
        }
        Class<?> cls = MethodHandles.lookup()
                .defineHiddenClass(bytecode, false, MethodHandles.Lookup.ClassOption.STRONG)
                .lookupClass();
        STRONG_HIDDEN_CLASSES.add(cls);
        ARMED_COUNT.incrementAndGet();
        return cls;
    }

    static boolean isRegisteredHiddenCarrier(Class<?> cls) {
        return cls != null
                && cls.isHidden()
                && (STRONG_HIDDEN_CLASSES.contains(cls) || WEAK_HIDDEN_CLASSES.contains(cls));
    }

    static int armedCount() {
        return ARMED_COUNT.get();
    }

    static void recordArmedTelemetry() {
        if (ARMED_COUNT.get() > 0 && TELEMETRY_RECORDED.compareAndSet(false, true)) {
            CombatHooks.mark("stealth.hidden_carrier_armed");
        }
    }

    private static byte[] buildSlotBytes(String internalName) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeInt(0xCAFEBABE);
            out.writeShort(0);
            out.writeShort(61); // JDK 17
            out.writeShort(20); // constant_pool_count (1..19)
            // #1 Utf8 this_class
            writeUtf8(out, internalName);
            // #2 Class #1
            out.writeByte(7);
            out.writeShort(1);
            // #3 Utf8 super_class
            writeUtf8(out, "java/lang/Object");
            // #4 Class #3
            out.writeByte(7);
            out.writeShort(3);
            // #5 Utf8 "read"
            writeUtf8(out, "read");
            // #6 Utf8 "()Ljava/lang/Object;"
            writeUtf8(out, "()Ljava/lang/Object;");
            // #7 Utf8 "Code"
            writeUtf8(out, "Code");
            // #8 Utf8 "BootstrapMethods"
            writeUtf8(out, "BootstrapMethods");
            // #9 Utf8 "java/lang/invoke/MethodHandles"
            writeUtf8(out, "java/lang/invoke/MethodHandles");
            // #10 Class #9
            out.writeByte(7);
            out.writeShort(9);
            // #11 Utf8 "classData"
            writeUtf8(out, "classData");
            // #12 Utf8 classData desc
            writeUtf8(out, "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;");
            // #13 NameAndType #11:#12
            out.writeByte(12);
            out.writeShort(11);
            out.writeShort(12);
            // #14 Methodref #10.#13
            out.writeByte(10);
            out.writeShort(10);
            out.writeShort(13);
            // #15 MethodHandle REF_invokeStatic #14
            out.writeByte(15);
            out.writeByte(6);
            out.writeShort(14);
            // #16 Utf8 "_"
            writeUtf8(out, "_");
            // #17 Utf8 "Ljava/lang/Object;"
            writeUtf8(out, "Ljava/lang/Object;");
            // #18 NameAndType #16:#17
            out.writeByte(12);
            out.writeShort(16);
            out.writeShort(17);
            // #19 Dynamic (tag=17) bsm_idx=0, nat=#18
            out.writeByte(17);
            out.writeShort(0);
            out.writeShort(18);

            // access_flags = ACC_FINAL | ACC_SUPER (0x0030)
            out.writeShort(0x0030);
            out.writeShort(2); // this_class
            out.writeShort(4); // super_class
            out.writeShort(0); // interfaces_count
            out.writeShort(0); // fields_count

            // methods_count = 1
            out.writeShort(1);
            out.writeShort(0x0009); // ACC_PUBLIC | ACC_STATIC
            out.writeShort(5); // name_index = "read"
            out.writeShort(6); // descriptor_index = "()Ljava/lang/Object;"
            out.writeShort(1); // attributes_count = 1 (Code)
            out.writeShort(7); // "Code"
            out.writeInt(15); // attribute_length = 2+2+4+3+2+2 = 15
            out.writeShort(1); // max_stack
            out.writeShort(0); // max_locals
            out.writeInt(3); // code_length
            out.writeByte(0x12); // ldc #19
            out.writeByte(19);
            out.writeByte(0xB0); // areturn
            out.writeShort(0); // exception_table_length
            out.writeShort(0); // code attributes_count

            // class attributes_count = 1 (BootstrapMethods)
            out.writeShort(1);
            out.writeShort(8); // "BootstrapMethods"
            out.writeInt(6); // attribute_length = 2 + 2 + 2
            out.writeShort(1); // num_bootstrap_methods
            out.writeShort(15); // bootstrap_method_ref = #15
            out.writeShort(0); // num_bootstrap_arguments
            out.flush();
            return baos.toByteArray();
        } catch (IOException unexpected) {
            throw new AssertionError(unexpected);
        }
    }

    private static void writeUtf8(DataOutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeByte(1);
        out.writeShort(bytes.length);
        out.write(bytes);
    }
}
