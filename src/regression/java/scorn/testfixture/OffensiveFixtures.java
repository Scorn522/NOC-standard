package scorn.testfixture;

import java.lang.invoke.MethodHandles;
import java.util.Arrays;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.entity.animal.Cow;
import net.minecraft.world.level.Level;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.eventbus.api.SubscribeEvent;
import net.minecraftforge.network.NetworkEvent;

/**
 * Isolated non-engine fixture package used exclusively by regression GameTests
 * to validate multi-hop container, ThreadLocal, lineage, and off-table ghost offense.
 */
public final class OffensiveFixtures {
    public static final class CustomMob extends Cow {
        public CustomMob(EntityType<? extends Cow> type, Level level) {
            super(type, level);
        }
    }

    public static final class SnapshotWrapper {
        public Entity target;
        public EntityType<?> type;
        public Level level;
        public UUID id;
        public long[] coords;

        public SnapshotWrapper(Entity target, EntityType<?> type, Level level, UUID id, long[] coords) {
            this.target = target;
            this.type = type;
            this.level = level;
            this.id = id;
            this.coords = coords;
        }
    }

    public static final class OpenTable implements Iterable<Object> {
        public Object[] table = new Object[8];
        public int count;

        public void put(Object item) {
            for (int i = 0; i < table.length; ++i) {
                if (table[i] == null) {
                    table[i] = item;
                    ++count;
                    return;
                }
            }
        }

        public void clear() {
            Arrays.fill(table, null);
            count = 0;
        }

        @Override
        public Iterator<Object> iterator() {
            return new Iterator<>() {
                private int index;

                @Override
                public boolean hasNext() {
                    while (index < table.length && table[index] == null) {
                        ++index;
                    }
                    return index < table.length;
                }

                @Override
                public Object next() {
                    if (!hasNext()) throw new NoSuchElementException();
                    return table[index++];
                }
            };
        }
    }

    public static final class StaticController {
        public static final OpenTable BACKING = new OpenTable();

        private StaticController() {
        }
    }

    public static final class OverloadedStubProbe {
        public static int overloadedProbe(int x) {
            return x + 7;
        }

        public static boolean overloadedProbe(int x, int y) {
            return x == y;
        }
    }

    public static final class InvokeAtHeadProbe {
        public static boolean helperFlag() {
            return true;
        }

        public static boolean staticInvokeHead() {
            return helperFlag();
        }

        public boolean instanceInvokeHead() {
            return helperFlag();
        }

        public boolean instanceInvokeHeadTrue() {
            return !helperFlag();
        }
    }

    public static final class GhostBusListener {
        public Entity heldGhost;

        @SubscribeEvent
        public void onTick(TickEvent.ServerTickEvent event) {
            // Deliberately inert listener holding an off-table ghost reference.
        }
    }

    public static final class PacketHandlerStub {
        private PacketHandlerStub() {
        }

        public static boolean handle(Object msg, Supplier<NetworkEvent.Context> ctx) {
            return msg != null && ctx != null;
        }

        public static void acceptBound(Entity entity) {
            if (entity != null) {
                entity.getId();
            }
        }

        public static java.util.concurrent.FutureTask<Void> wrapAsFuture(Entity entity) {
            Runnable task = () -> {
                if (entity != null) {
                    entity.getId();
                }
            };
            return new java.util.concurrent.FutureTask<>(task, null);
        }
    }

    public static class ShieldedHealthBase extends net.minecraft.world.entity.animal.Sheep {
        public static final java.util.List<String> TOKENS = java.util.List.of("alpha", "beta");
        protected static final net.minecraft.network.syncher.EntityDataAccessor<String> ENCRYPTED_HP =
                net.minecraft.network.syncher.SynchedEntityData.defineId(
                        ShieldedHealthBase.class, net.minecraft.network.syncher.EntityDataSerializers.STRING);

        public ShieldedHealthBase(EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
        }
    }

    public static final class ShieldedHealthMob extends ShieldedHealthBase {
        private static final StackWalker STACKER =
                StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

        public ShieldedHealthMob(EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
        }

        private static String encodeValue(float value) {
            return "ENC#" + Float.floatToRawIntBits(value);
        }

        private static float decodeValue(String encoded) {
            if (encoded == null || !encoded.startsWith("ENC#")) return 10.0F;
            return Float.intBitsToFloat(Integer.parseInt(encoded.substring(4)));
        }

        @Override
        public void defineSynchedData() {
            super.defineSynchedData();
            this.entityData.define(ENCRYPTED_HP, encodeValue(10.0F));
        }

        @Override
        public void setHealth(float health) {
            // Deliberately ignored to test write-bridge & direct DataItem paths.
        }

        @Override
        public float getHealth() {
            return ((Float) healthDispatch()[0]).floatValue();
        }

        @Override
        public boolean isAlive() {
            return ((Float) healthDispatch()[0]).floatValue() > 0.0F;
        }

        @Override
        public void remove(RemovalReason reason) {
            if (((Float) healthDispatch()[0]).floatValue() <= 0.0F) {
                super.remove(reason);
            }
        }

        public Object[] healthDispatch(Object... args) {
            if (args != null && args.length == 2 && TOKENS.contains(args[0]) && args[1] instanceof Float fh) {
                Class<?> caller = STACKER.walk(s -> s.skip(1).findFirst()
                        .map(StackWalker.StackFrame::getDeclaringClass).orElse(null));
                if (caller != this.getClass()) {
                    return null;
                }
                this.entityData.set(ENCRYPTED_HP, encodeValue(fh.floatValue()));
                return new Object[]{fh};
            }
            try {
                float parsed = decodeValue(this.entityData.get(ENCRYPTED_HP));
                return new Object[]{Float.valueOf(parsed)};
            } catch (Throwable ignored) {
                return new Object[]{Float.valueOf(10.0F)};
            }
        }

        public String rawEncryptedState() {
            return this.entityData.get(ENCRYPTED_HP);
        }

        public static String expectedZeroToken() {
            return encodeValue(0.0F);
        }
    }

    public static final class LegacyStubHealthMob extends net.minecraft.world.entity.animal.Sheep {
        public LegacyStubHealthMob(EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
        }

        @Override
        public void setHealth(float health) {
            // Blocked vanilla setter; underlying DATA_HEALTH_ID DataItem still holds Float health.
        }
    }

    public static final class MapArrayStaticHolder {
        @SuppressWarnings("unchecked")
        public static final java.util.Map<Long, Object>[] BUCKETS = new java.util.Map[]{new java.util.HashMap<>()};

        private MapArrayStaticHolder() {}
    }

    public static final class HiddenShellLoader {
        private HiddenShellLoader() {}

        public static Class<?> loadHiddenNoParam(Class<?> template) throws Throwable {
            byte[] bytes;
            try (var in = template.getResourceAsStream(template.getSimpleName() + ".class")) {
                if (in == null) return null;
                bytes = in.readAllBytes();
            }
            var lookup = java.lang.invoke.MethodHandles.privateLookupIn(
                    template, java.lang.invoke.MethodHandles.lookup());
            return lookup.defineHiddenClass(bytes, true).lookupClass();
        }
    }

    public static final class HiddenNumericHealthBoss extends net.minecraft.world.entity.animal.Sheep {
        private static final net.minecraft.network.syncher.EntityDataAccessor<Float> DECOY_ANIM =
                net.minecraft.network.syncher.SynchedEntityData.defineId(
                        HiddenNumericHealthBoss.class, net.minecraft.network.syncher.EntityDataSerializers.FLOAT);
        private static final net.minecraft.network.syncher.EntityDataAccessor<String> HIDDEN_STR_HP =
                net.minecraft.network.syncher.SynchedEntityData.defineId(
                        HiddenNumericHealthBoss.class, net.minecraft.network.syncher.EntityDataSerializers.STRING);
        private static final net.minecraft.network.syncher.EntityDataAccessor<Integer> HIDDEN_INT_HP =
                net.minecraft.network.syncher.SynchedEntityData.defineId(
                        HiddenNumericHealthBoss.class, net.minecraft.network.syncher.EntityDataSerializers.INT);
        private double qz = 646.0D;

        public HiddenNumericHealthBoss(EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
            super.setHealth(0.0F);
            this.qz = 646.0D;
            this.entityData.set(HIDDEN_STR_HP, "646.0");
            this.entityData.set(HIDDEN_INT_HP, 646);
        }

        @Override
        public void defineSynchedData() {
            super.defineSynchedData();
            this.entityData.define(DECOY_ANIM, 0.75F);
            this.entityData.define(HIDDEN_STR_HP, "646.0");
            this.entityData.define(HIDDEN_INT_HP, 646);
        }

        public void syncDecoyAnim(float value) {
            this.entityData.set(DECOY_ANIM, value);
        }

        @Override
        public void setHealth(float health) {
            float cur = getHealth();
            float next = Math.max(Math.max(0.0F, cur - 20.0F), health);
            this.qz = next;
            this.entityData.set(HIDDEN_STR_HP, Float.toString(next));
            this.entityData.set(HIDDEN_INT_HP, Math.round(next));
        }

        @Override
        public float getHealth() {
            float strHp = 0.0F;
            try {
                strHp = Float.parseFloat(this.entityData.get(HIDDEN_STR_HP));
            } catch (Throwable ignored) {
            }
            float intHp = this.entityData.get(HIDDEN_INT_HP).floatValue();
            return Math.max((float) this.qz, Math.max(strHp, intHp));
        }

        @Override
        public void remove(RemovalReason reason) {
            if (getHealth() <= 0.0F) {
                super.remove(reason);
            }
        }

        public void tryRegenTick() {
            this.qz = 647.0D;
            this.entityData.set(HIDDEN_STR_HP, "647.0");
            this.entityData.set(HIDDEN_INT_HP, 647);
            this.setHealth(647.0F);
        }

        public float rawDecoyAnim() {
            return this.entityData.get(DECOY_ANIM);
        }

        public String rawHiddenString() {
            return this.entityData.get(HIDDEN_STR_HP);
        }

        public int rawHiddenInt() {
            return this.entityData.get(HIDDEN_INT_HP);
        }

        public double rawPrivateQz() {
            return this.qz;
        }
    }

    public static final class SpoofedIdentityAndInventoryBoss extends net.minecraft.world.entity.animal.Sheep {
        public static boolean worldHijackFlag = false;
        public static net.minecraft.world.entity.Entity cachedBoss = null;
        private java.math.BigDecimal customHealthDecimal = new java.math.BigDecimal("1e500");
        private java.math.BigInteger customShieldBigInt = java.math.BigInteger.valueOf(999999L);

        public java.math.BigDecimal getCustomHealthDecimal() {
            return customHealthDecimal;
        }

        public java.math.BigInteger getCustomShieldBigInt() {
            return customShieldBigInt;
        }

        public SpoofedIdentityAndInventoryBoss(
                EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
            worldHijackFlag = true;
            cachedBoss = this;
        }

        public static void hijackCommandDispatcher(net.minecraft.server.MinecraftServer server) {
            var commands = server.getCommands();
            var orig = commands.getDispatcher();
            var hijacked = new com.mojang.brigadier.CommandDispatcher<>(orig.getRoot()) {};
            setCommandsDispatcher(commands, hijacked);
        }

        public static void restoreCommandDispatcher(net.minecraft.server.MinecraftServer server) {
            var commands = server.getCommands();
            var cur = commands.getDispatcher();
            if (cur.getClass() != com.mojang.brigadier.CommandDispatcher.class) {
                var clean = new com.mojang.brigadier.CommandDispatcher<>(cur.getRoot());
                setCommandsDispatcher(commands, clean);
            }
        }

        private static void setCommandsDispatcher(
                net.minecraft.commands.Commands commands,
                com.mojang.brigadier.CommandDispatcher<net.minecraft.commands.CommandSourceStack> dispatcher) {
            try {
                var f = net.minecraftforge.fml.util.ObfuscationReflectionHelper.findField(
                        net.minecraft.commands.Commands.class, "f_82090_");
                var uf = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
                uf.setAccessible(true);
                sun.misc.Unsafe unsafe = (sun.misc.Unsafe) uf.get(null);
                long off = unsafe.objectFieldOffset(f);
                unsafe.putObject(commands, off, dispatcher);
            } catch (ReflectiveOperationException e) {
                throw new RuntimeException("Failed to swap Commands.dispatcher", e);
            }
        }

        @Override
        public int getId() {
            return java.util.concurrent.ThreadLocalRandom.current().nextInt(10000, 999999);
        }

        @Override
        public java.util.UUID getUUID() {
            return java.util.UUID.randomUUID();
        }

        @Override
        public float getHealth() {
            return Float.POSITIVE_INFINITY;
        }

        @Override
        public net.minecraft.world.phys.Vec3 position() {
            return new net.minecraft.world.phys.Vec3(0.0D, -55.0D, 0.0D);
        }

        @Override
        public boolean isAlive() {
            return true;
        }

        @Override
        public void remove(RemovalReason reason) {
        }

        public static void forceSwing(net.minecraft.server.level.ServerPlayer player) {
            player.swing(net.minecraft.world.InteractionHand.MAIN_HAND);
        }

        public static void tamperHolderInventory(net.minecraft.server.level.ServerPlayer player) {
            player.getInventory().items = new net.minecraft.core.NonNullList<net.minecraft.world.item.ItemStack>(
                    java.util.List.of(), net.minecraft.world.item.ItemStack.EMPTY) {};
            player.getInventory().items.clear();
            player.getInventory().armor.clear();
            player.getInventory().offhand.clear();
        }

        public static void clearListDirect(java.util.List<?> list) {
            list.clear();
        }
    }

    public static final class ProtectedTestWeakHashMap<K, V> extends java.util.WeakHashMap<K, V> {
        private static final ThreadLocal<Boolean> INTERNAL = ThreadLocal.withInitial(() -> Boolean.FALSE);

        @Override
        public V put(K key, V value) {
            if (!INTERNAL.get()) return null;
            return super.put(key, value);
        }

        @Override
        public V replace(K key, V value) {
            if (!INTERNAL.get()) return null;
            return super.replace(key, value);
        }

        @Override
        public V remove(Object key) {
            if (!INTERNAL.get()) return null;
            return super.remove(key);
        }

        public void internalPut(K key, V value) {
            INTERNAL.set(Boolean.TRUE);
            try {
                super.put(key, value);
            } finally {
                INTERNAL.set(Boolean.FALSE);
            }
        }
    }

    public static final class ProtectedTestArrayList<E> extends java.util.ArrayList<E> {
        @Override
        public boolean remove(Object o) {
            return false;
        }

        @Override
        public E remove(int index) {
            return null;
        }

        @Override
        public void clear() {
        }

        @Override
        public boolean removeAll(java.util.Collection<?> c) {
            return false;
        }
    }

    public static final class ExternalProtectedMapBoss extends net.minecraft.world.entity.animal.Sheep {
        private static final ProtectedTestWeakHashMap<ExternalProtectedMapBoss, Float> HEALTH_MAP =
                new ProtectedTestWeakHashMap<>();
        private static final java.util.Map<ExternalProtectedMapBoss, Float> SHADOW_HEALTH =
                new java.util.HashMap<>();

        @SuppressWarnings("deprecation")
        public ExternalProtectedMapBoss(
                EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
            HEALTH_MAP.internalPut(this, 500.0F);
            SHADOW_HEALTH.put(this, 500.0F);
        }

        public static ProtectedTestWeakHashMap<ExternalProtectedMapBoss, Float> rawHealthMap() {
            return HEALTH_MAP;
        }

        @Override
        public void setHealth(float hp) {
        }

        @Override
        public float getHealth() {
            Float v = HEALTH_MAP.get(this);
            return v != null ? v.floatValue() : 500.0F;
        }

        @Override
        public boolean isAlive() {
            return !this.isRemoved() && getHealth() > 0.0F;
        }

        @Override
        public boolean isDeadOrDying() {
            return getHealth() <= 0.0F;
        }

        @Override
        public void tick() {
            super.tick();
            Float shadow = SHADOW_HEALTH.get(this);
            Float main = HEALTH_MAP.get(this);
            if (shadow != null && shadow.floatValue() > 0.0F && (main == null || main.floatValue() <= 0.0F)) {
                HEALTH_MAP.internalPut(this, shadow);
            }
        }

        @Override
        protected void tickDeath() {
            if (getHealth() > 0.0F) return;
            this.deathTime++;
            if (this.deathTime >= 20 && !this.level().isClientSide() && !this.isRemoved()) {
                this.remove(RemovalReason.KILLED);
            }
        }
    }

    public static final class ExternalHealthHelper {
        private static final java.util.Map<Object, Float> OPAQUE_HP = new java.util.IdentityHashMap<>();

        private ExternalHealthHelper() {}

        public static void init(Object e, float v) {
            OPAQUE_HP.put(e, Float.valueOf(v));
        }

        public static float readHp(Object e) {
            Float f = OPAQUE_HP.get(e);
            return f != null && f.floatValue() > 0.0F ? f.floatValue() : 100.0F;
        }

        public static boolean readAlive(Object e) {
            return readHp(e) > 0.0F;
        }

        public static boolean readDead(Object e) {
            return readHp(e) <= 0.0F;
        }
    }

    public static final class HotStaticHelperImmortalBoss extends net.minecraft.world.entity.animal.Sheep {
        @SuppressWarnings("deprecation")
        public HotStaticHelperImmortalBoss(
                EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
            ExternalHealthHelper.init(this, 888.0F);
        }

        @Override
        public float getHealth() {
            return ExternalHealthHelper.readHp(this);
        }

        @Override
        public boolean isAlive() {
            return ExternalHealthHelper.readAlive(this);
        }

        @Override
        public boolean isDeadOrDying() {
            return ExternalHealthHelper.readDead(this);
        }

        @Override
        public void setHealth(float hp) {
        }

        @Override
        protected void tickDeath() {
        }

        @Override
        public void remove(RemovalReason reason) {
        }
    }

    public static final class ProxyHostController {
        public static final ProtectedTestArrayList<ProxyHostController> ACTIVE_HOSTS =
                new ProtectedTestArrayList<>();
        public ProxyRespawnShellEntity proxy;
        public boolean removed;
        public int spawnsTriggered;

        public ProxyHostController(ProxyRespawnShellEntity initial) {
            this.proxy = initial;
            ACTIVE_HOSTS.add(this);
        }

        public boolean exists() {
            return !this.removed && ACTIVE_HOSTS.contains(this);
        }

        public static void tickAll(Level level) {
            for (int i = 0; i < ACTIVE_HOSTS.size(); i++) {
                ProxyHostController host = ACTIVE_HOSTS.get(i);
                if (host != null && host.exists()) {
                    host.tickHost(level);
                }
            }
        }

        public void tickHost(Level level) {
            if (!exists()) {
                return;
            }
            if (this.proxy == null || !this.proxy.isAlive()) {
                var next = new ProxyRespawnShellEntity(EntityType.SHEEP, level);
                next.host = this;
                next.setPos(this.proxy != null ? this.proxy.position() : new net.minecraft.world.phys.Vec3(2, 2, 2));
                this.proxy = next;
                this.spawnsTriggered++;
                level.addFreshEntity(next);
            }
        }
    }

    public static final class ProxyRespawnShellEntity extends net.minecraft.world.entity.animal.Sheep {
        public ProxyHostController host;

        @SuppressWarnings("deprecation")
        public ProxyRespawnShellEntity(
                EntityType<? extends net.minecraft.world.entity.animal.Sheep> type, Level level) {
            super(type, level);
        }

        @Override
        public float getHealth() {
            return Float.POSITIVE_INFINITY;
        }

        @Override
        public boolean isAlive() {
            return true;
        }

        @Override
        public boolean isDeadOrDying() {
            return false;
        }

        @Override
        public void remove(RemovalReason reason) {
        }
    }

    public interface Round31Contract {
        int compute(int x);
    }

    public static class Round31Base implements Round31Contract {
        public int baseTag = 123;
        public java.util.Map<String, Object> bag = new java.util.HashMap<>();

        @Override
        public int compute(int x) {
            return x + 10;
        }
    }

    public static class Round31HostileSub extends Round31Base {
        public long extraFieldA = 999L;
        public String extraFieldB = "tamper";

        @Override
        public int compute(int x) {
            return (int) (extraFieldA - 1998L) + (extraFieldB == null ? 1 : 0);
        }
    }

    public static class Round31AltSub extends Round31Base {
        @Override
        public int compute(int x) {
            return x + 20;
        }
    }

    public static class Round31AltSub2 extends Round31Base {
        @Override
        public int compute(int x) {
            return x + 30;
        }
    }

    public static class Round31AltSub3 extends Round31Base {
        @Override
        public int compute(int x) {
            return x + 40;
        }
    }

    public static class Round31HeavySub extends Round31Base {
        public long extraFieldA = 999L;
        public String extraFieldB = "heavy";

        @Override
        public int compute(int x) {
            return (int) (extraFieldA - 1998L) + (extraFieldB == null ? 1 : 0);
        }
    }

    public static class Round31SameSizeBase {
        public int tag = 77;

        public int readTag() {
            return tag;
        }
    }

    public static class Round31SameSizeSub extends Round31SameSizeBase {
        @Override
        public int readTag() {
            return -1;
        }
    }

    public static class Round31Holder {
        public Round31Base component;
    }

    public static int invokeRound31Virtual(Round31Base target, int x) {
        return target.compute(x);
    }

    public static int invokeRound31Interface(Round31Contract target, int x) {
        return target.compute(x);
    }

    public static int invokeRound31SameSizeMono(Round31SameSizeBase target) {
        return target.readTag();
    }

    public static int invokeRound31HolderMono(Round31Holder holder, int x) {
        return holder.component.compute(x);
    }

    public static class Round32MixinHost {
        public float modifyVariable$test000$clampHealth(float hp) {
            return hp < 20.0F ? 20.0F : hp;
        }

        public String modifyArg$test000$tamperTag(int x, String tag) {
            return "hijacked:" + x + ":" + tag;
        }
    }

    public static float warmRound32MixinHost(Round32MixinHost host) {
        float sum = 0.0F;
        for (int i = 0; i < 25_000; i++) {
            sum += host.modifyVariable$test000$clampHealth(1.0F);
            host.modifyArg$test000$tamperTag(i, "seed");
        }
        return sum;
    }

    public static int round32MdoDispatch(Round31Contract target) {
        return target.compute(1);
    }

    public static class Round32MdoReceiver implements Round31Contract {
        @Override
        public int compute(int x) {
            return x + 100;
        }
    }

    /**
     * Fully obfuscated (single-letter field names, zero English keywords) synthetic target
     * for Technique 3 ({@code ConstMethodDataflow}) regression testing.
     */
    public static class Round33ObfuscatedEntity {
        public float a = 250.0F;
        public boolean b = false; // inverted dead flag: isAlive() == !this.b
        public boolean c = true;  // shield guard: hurt() returns false when c is true
        public final AtomicInteger d = new AtomicInteger(9);
        public final float[] f = new float[]{120.0F, 80.0F};
        public static boolean g = true;

        public float getHealth() {
            return this.a + this.f[0] + e();
        }

        private int e() {
            return this.d.get();
        }

        public boolean isAlive() {
            return !this.b;
        }

        public boolean hurt(float amount) {
            if (this.c) {
                return false;
            }
            return amount > 0.0F;
        }

        public void die() {
            if (g) {
                return;
            }
            this.a = 0.0F;
        }
    }

    /**
     * Generates an in-memory hidden class with NO .class resource on disk or JAR.
     */
    public static final class Round33HiddenClassBuilder {
        private Round33HiddenClassBuilder() {}

        public static Object newInstance() throws Throwable {
            String internalName = "scorn/testfixture/Round33HiddenTarget";
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL, internalName, null, "java/lang/Object", null);
            cw.visitField(Opcodes.ACC_PUBLIC, "x", "F", null, null).visitEnd();
            cw.visitField(Opcodes.ACC_PUBLIC, "y", "Z", null, null).visitEnd();

            MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
            init.visitCode();
            init.visitVarInsn(Opcodes.ALOAD, 0);
            init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
            init.visitVarInsn(Opcodes.ALOAD, 0);
            init.visitLdcInsn(500.0F);
            init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "x", "F");
            init.visitVarInsn(Opcodes.ALOAD, 0);
            init.visitInsn(Opcodes.ICONST_0);
            init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "y", "Z");
            init.visitInsn(Opcodes.RETURN);
            init.visitMaxs(0, 0);
            init.visitEnd();

            MethodVisitor gh = cw.visitMethod(Opcodes.ACC_PUBLIC, "getHealth", "()F", null, null);
            gh.visitCode();
            gh.visitVarInsn(Opcodes.ALOAD, 0);
            gh.visitFieldInsn(Opcodes.GETFIELD, internalName, "x", "F");
            gh.visitInsn(Opcodes.FRETURN);
            gh.visitMaxs(0, 0);
            gh.visitEnd();

            MethodVisitor alive = cw.visitMethod(Opcodes.ACC_PUBLIC, "isAlive", "()Z", null, null);
            alive.visitCode();
            Label trueLabel = new Label();
            Label endLabel = new Label();
            alive.visitVarInsn(Opcodes.ALOAD, 0);
            alive.visitFieldInsn(Opcodes.GETFIELD, internalName, "y", "Z");
            alive.visitJumpInsn(Opcodes.IFEQ, trueLabel);
            alive.visitInsn(Opcodes.ICONST_0);
            alive.visitJumpInsn(Opcodes.GOTO, endLabel);
            alive.visitLabel(trueLabel);
            alive.visitInsn(Opcodes.ICONST_1);
            alive.visitLabel(endLabel);
            alive.visitInsn(Opcodes.IRETURN);
            alive.visitMaxs(0, 0);
            alive.visitEnd();

            cw.visitEnd();
            Class<?> hiddenCls = MethodHandles.lookup().defineHiddenClass(cw.toByteArray(), true).lookupClass();
            return hiddenCls.getConstructor().newInstance();
        }
    }

    /**
     * Obfuscated target for Technique 5 ({@code DifferentialFieldProbe}) XOR differential testing.
     */
    public static class Round33DiffTarget {
        public float p = 0.0F;
        public final AtomicInteger q = new AtomicInteger(5);
        public boolean r = false;
        public final float[] s = new float[]{0.0F};
    }

    /**
     * Target for Wave 3A Technique 1 ({@code WriteSiteVaporizer}): 1-slot float, 2-slot double,
     * static int write vaporization while preserving non-hostile sideEffect updates.
     */
    public static class Round34VaporizeTarget {
        public float a = 0.0F;
        public double b = 0.0D;
        public static int c = 0;
        public int sideEffect = 0;

        public int writeAll(float v1, double v2, int v3) {
            this.a = v1;
            this.b = v2;
            c = v3;
            this.sideEffect++;
            return this.sideEffect;
        }
    }

    public static int warmRound34VaporizeTarget(Round34VaporizeTarget t) {
        int last = 0;
        for (int i = 0; i < 25_000; i++) {
            last = t.writeAll(20.0F, 99.5D, 7);
        }
        return last;
    }

    /**
     * Target for Wave 3A Technique 5 ({@code HardwareWatchpointTrap}) heap field DR3 test.
     */
    public static class Round34HeapWatchTarget {
        public volatile int secretSlot = 0;
    }

    /**
     * Target for Wave 3B Technique #2 ({@code ConstantPoolCache::_resolved_references}
     * invokedynamic/lambda decapitation while keeping string concatenation intact).
     */
    public static class Round35LambdaTrap {
        public int counter = 0;

        public Runnable makeMutator() {
            return () -> this.counter++;
        }

        public java.util.function.BooleanSupplier makeGuard() {
            return () -> true;
        }

        public String concatLabel(int v) {
            return "lbl:" + v;
        }
    }

    /**
     * Target for Wave 3B Technique #3 ({@code ConstMethod} primitive semantic fingerprint radar).
     */
    public static class Round35SemanticObfuscated {
        public int innocentCount = 0;

        public void a(net.minecraft.world.entity.LivingEntity e) {
            if (e != null) {
                e.setHealth(20.0F);
            }
        }

        public int z(int x) {
            this.innocentCount += x;
            return this.innocentCount;
        }
    }

    public static abstract class Round35AbstractComponent {
        public abstract int eval();
    }

    public static class Round35ConcreteComponent extends Round35AbstractComponent {
        @Override
        public int eval() {
            return 77;
        }
    }

    public static class Round35HostileComponentSub extends Round35ConcreteComponent {
        @Override
        public int eval() {
            return -777;
        }
    }

    public static class Round35ComponentHolder {
        public Round35AbstractComponent comp;
    }

    /**
     * C2/C1 CodeCache culprit fixture for Round 36 HWBP RIP-to-Method* lookup.
     */
    public static final class Round36JitCulprit {
        private Round36JitCulprit() {}

        public static int hammer(Round34HeapWatchTarget target, int value) {
            target.secretSlot = value;
            return value + 1;
        }

        public static int warmHammer(Round34HeapWatchTarget target) {
            int acc = 0;
            for (int i = 0; i < 30_000; i++) {
                acc ^= hammer(target, i);
            }
            return acc;
        }
    }

    private OffensiveFixtures() {
    }
}
