package scorn.testfixture;

import java.util.Arrays;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.function.Supplier;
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
        protected void defineSynchedData() {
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
        protected void defineSynchedData() {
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

    private OffensiveFixtures() {
    }
}
