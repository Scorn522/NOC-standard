package scorn.noc;

import java.util.UUID;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.fml.DistExecutor;
import net.minecraftforge.network.NetworkDirection;
import net.minecraftforge.network.NetworkRegistry;
import net.minecraftforge.network.PacketDistributor;
import net.minecraftforge.network.simple.SimpleChannel;

final class BladeNetwork {
    private static final String VERSION = "8";
    private static final SimpleChannel CHANNEL = NetworkRegistry.newSimpleChannel(
            new ResourceLocation(NocturneMod.ID, "combat"), () -> VERSION, VERSION::equals, VERSION::equals);

    private BladeNetwork() {}

    static void register() {
        CHANNEL.messageBuilder(Attack.class, 0, NetworkDirection.PLAY_TO_SERVER)
                .encoder(Attack::encode).decoder(Attack::decode)
                .consumerMainThread((message, context) -> {
                    var sender = context.get().getSender();
                    if (sender != null) {
                        Combat.request(sender, message);
                    }
                }).add();
        CHANNEL.messageBuilder(Removed.class, 1, NetworkDirection.PLAY_TO_CLIENT)
                .encoder(Removed::encode).decoder(Removed::decode)
                .consumerMainThread((message, context) ->
                        DistExecutor.unsafeRunWhenOn(Dist.CLIENT, () -> () -> ClientCombat.removed(message))).add();
        CHANNEL.messageBuilder(Sweep.class, 2, NetworkDirection.PLAY_TO_SERVER)
                .encoder(Sweep::encode).decoder(Sweep::decode)
                .consumerMainThread((message, context) -> {
                    var sender = context.get().getSender();
                    if (sender != null) {
                        Combat.sweepRequest(sender, message);
                    }
                }).add();
        CHANNEL.messageBuilder(ClearDrops.class, 3, NetworkDirection.PLAY_TO_SERVER)
                .encoder(ClearDrops::encode).decoder(ClearDrops::decode)
                .consumerMainThread((message, context) -> {
                    var sender = context.get().getSender();
                    if (sender != null) {
                        Combat.clearDropsRequest(sender, message);
                    }
                }).add();
        CHANNEL.messageBuilder(RangeUpdate.class, 4, NetworkDirection.PLAY_TO_SERVER)
                .encoder(RangeUpdate::encode).decoder(RangeUpdate::decode)
                .consumerMainThread((message, context) -> {
                    var sender = context.get().getSender();
                    if (sender != null) {
                        Combat.updateRangeRequest(sender, message);
                    }
                }).add();
        CHANNEL.messageBuilder(RangeSync.class, 5, NetworkDirection.PLAY_TO_CLIENT)
                .encoder(RangeSync::encode).decoder(RangeSync::decode)
                .consumerMainThread((message, context) ->
                        DistExecutor.unsafeRunWhenOn(Dist.CLIENT, () -> () -> ClientCombat.onRangeSync(message))).add();
        CHANNEL.messageBuilder(DeathExecSync.class, 6, NetworkDirection.PLAY_TO_CLIENT)
                .encoder(DeathExecSync::encode).decoder(DeathExecSync::decode)
                .consumerMainThread((message, context) ->
                        DistExecutor.unsafeRunWhenOn(Dist.CLIENT, () -> () ->
                                DeathExecutionClient.onServerSync(message.active(), message.targetUuid()))).add();
        CHANNEL.messageBuilder(DeathItemUse.class, 7, NetworkDirection.PLAY_TO_SERVER)
                .encoder(DeathItemUse::encode).decoder(DeathItemUse::decode)
                .consumerMainThread((message, context) -> {
                    var sender = context.get().getSender();
                    if (sender != null) {
                        net.minecraft.world.InteractionHand hand = message.mainHand()
                                ? net.minecraft.world.InteractionHand.MAIN_HAND
                                : net.minecraft.world.InteractionHand.OFF_HAND;
                        if (CombatHooks.isDeathItemStack(sender.getItemInHand(hand))
                                || CombatHooks.isDeathItemStack(sender.getMainHandItem())
                                || CombatHooks.isDeathItemStack(sender.getOffhandItem())) {
                            sender.swing(hand, true);
                            if (!CombatKernel.holdingAny(sender)) {
                                DeathExecutionEngine.triggerServer(sender);
                            }
                        }
                    }
                }).add();
    }

    static void sendAttack(Attack message) {
        CHANNEL.sendToServer(message);
    }

    static void sendSweep(Sweep message) {
        CHANNEL.sendToServer(message);
    }

    static void sendClearDrops(ClearDrops message) {
        CHANNEL.sendToServer(message);
    }

    static void sendRangeUpdate(double range, double coneReach) {
        sendSettingsUpdate(range, coneReach, NocConfig.zeroHealthMode(), NocConfig.eraseEnabled());
    }

    static void sendSettingsUpdate(double range, double coneReach, NocConfig.ZeroHealthMode zeroHealthMode,
                                   boolean erase) {
        CHANNEL.sendToServer(new RangeUpdate(NocConfig.clampRange(range), NocConfig.clampConeReach(coneReach),
                zeroHealthMode, erase));
    }

    static void syncRangeToPlayer(ServerPlayer player) {
        if (player == null || player.connection == null) {
            return;
        }
        try {
            CHANNEL.send(PacketDistributor.PLAYER.with(() -> player),
                    new RangeSync(NocConfig.range(), NocConfig.coneReach(),
                            NocConfig.zeroHealthMode(), NocConfig.eraseEnabled()));
        } catch (RuntimeException ignored) {
        }
    }

    static void broadcastRange(net.minecraft.server.MinecraftServer server) {
        if (server == null) {
            return;
        }
        for (ServerPlayer player : server.getPlayerList().getPlayers()) {
            syncRangeToPlayer(player);
        }
    }

    static void syncDeathExec(ServerPlayer player, boolean active) {
        if (player == null || player.connection == null) {
            return;
        }
        try {
            CHANNEL.send(PacketDistributor.PLAYER.with(() -> player),
                    new DeathExecSync(active, player.getUUID()));
        } catch (RuntimeException ignored) {
        }
    }

    static void sendDeathItemUse(boolean mainHand) {
        CHANNEL.sendToServer(new DeathItemUse(mainHand));
    }

    static boolean syncToPlayer(ServerPlayer player, ServerLevel level, int id, UUID uuid, String label) {
        if (player == null || player.connection == null || level == null || uuid == null) {
            return false;
        }
        try {
            CHANNEL.send(PacketDistributor.PLAYER.with(() -> player),
                    new Removed(level.dimension().location(), id, uuid, label == null ? "" : label,
                            "", "", false, java.util.List.of()));
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    static boolean sync(ServerLevel level, int id, UUID uuid) {
        return sync(level, id, uuid, "", "", "", false, java.util.List.of());
    }

    static boolean sync(ServerLevel level, int id, UUID uuid, String label) {
        return sync(level, id, uuid, label, "", "", false, java.util.List.of());
    }

    static boolean sync(ServerLevel level, int id, UUID uuid, String label, String typeKey, boolean anomalous) {
        return sync(level, id, uuid, label, "", typeKey, anomalous, java.util.List.of());
    }

    static boolean sync(ServerLevel level, int id, UUID uuid, String label, String fallbackLabel,
                        String typeKey, boolean anomalous, java.util.List<UUID> bossUuids) {
        if (level.players().isEmpty()) {
            return false;
        }
        try {
            CHANNEL.send(PacketDistributor.DIMENSION.with(level::dimension),
                    new Removed(level.dimension().location(), id, uuid,
                            label == null ? "" : label,
                            fallbackLabel == null ? "" : fallbackLabel,
                            typeKey == null ? "" : typeKey,
                            anomalous,
                            bossUuids == null ? java.util.List.of() : bossUuids));
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    static final class Attack {
        private final ResourceLocation dimension;
        private final int id;
        private final UUID uuid;

        Attack(ResourceLocation dimension, int id, UUID uuid) {
            this.dimension = dimension;
            this.id = id;
            this.uuid = uuid;
        }

        ResourceLocation dimension() { return dimension; }
        int id() { return id; }
        UUID uuid() { return uuid; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
            buffer.writeVarInt(id);
            buffer.writeUUID(uuid);
        }

        static Attack decode(FriendlyByteBuf buffer) {
            return new Attack(buffer.readResourceLocation(), buffer.readVarInt(), buffer.readUUID());
        }
    }

    static final class Removed {
        private final ResourceLocation dimension;
        private final int id;
        private final UUID uuid;
        private final String label;
        private final String fallbackLabel;
        private final String typeKey;
        private final boolean anomalous;
        private final java.util.List<UUID> bossUuids;

        Removed(ResourceLocation dimension, int id, UUID uuid, String label, String fallbackLabel,
                String typeKey, boolean anomalous, java.util.List<UUID> bossUuids) {
            this.dimension = dimension;
            this.id = id;
            this.uuid = uuid;
            this.label = label;
            this.fallbackLabel = fallbackLabel;
            this.typeKey = typeKey;
            this.anomalous = anomalous;
            this.bossUuids = bossUuids;
        }

        Removed(ResourceLocation dimension, int id, UUID uuid, String label, String typeKey, boolean anomalous) {
            this(dimension, id, uuid, label, "", typeKey, anomalous, java.util.List.of());
        }

        ResourceLocation dimension() { return dimension; }
        int id() { return id; }
        UUID uuid() { return uuid; }
        String label() { return label; }
        String fallbackLabel() { return fallbackLabel; }
        String typeKey() { return typeKey; }
        boolean anomalous() { return anomalous; }
        java.util.List<UUID> bossUuids() { return bossUuids; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
            buffer.writeVarInt(id);
            buffer.writeUUID(uuid);
            buffer.writeUtf(label == null ? "" : label, 128);
            buffer.writeUtf(fallbackLabel == null ? "" : fallbackLabel, 128);
            buffer.writeUtf(typeKey == null ? "" : typeKey, 128);
            buffer.writeBoolean(anomalous);
            java.util.List<UUID> ids = bossUuids == null ? java.util.List.of() : bossUuids;
            int count = Math.min(ids.size(), 16);
            buffer.writeVarInt(count);
            for (int i = 0; i < count; i++) {
                UUID u = ids.get(i);
                buffer.writeUUID(u != null ? u : uuid);
            }
        }

        static Removed decode(FriendlyByteBuf buffer) {
            ResourceLocation dim = buffer.readResourceLocation();
            int id = buffer.readVarInt();
            UUID uuid = buffer.readUUID();
            String label = buffer.readUtf(128);
            String fallbackLabel = buffer.readUtf(128);
            String typeKey = buffer.readUtf(128);
            boolean anomalous = buffer.readBoolean();
            int count = Math.max(0, Math.min(buffer.readVarInt(), 16));
            java.util.List<UUID> bossUuids = new java.util.ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                bossUuids.add(buffer.readUUID());
            }
            return new Removed(dim, id, uuid, label, fallbackLabel, typeKey, anomalous, bossUuids);
        }
    }

    static final class Sweep {
        private final ResourceLocation dimension;

        Sweep(ResourceLocation dimension) {
            this.dimension = dimension;
        }

        ResourceLocation dimension() { return dimension; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
        }

        static Sweep decode(FriendlyByteBuf buffer) {
            return new Sweep(buffer.readResourceLocation());
        }
    }

    static final class ClearDrops {
        private final ResourceLocation dimension;

        ClearDrops(ResourceLocation dimension) {
            this.dimension = dimension;
        }

        ResourceLocation dimension() { return dimension; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
        }

        static ClearDrops decode(FriendlyByteBuf buffer) {
            return new ClearDrops(buffer.readResourceLocation());
        }
    }

    static final class RangeUpdate {
        private final double range;
        private final double coneReach;
        private final NocConfig.ZeroHealthMode zeroHealthMode;
        private final boolean erase;

        RangeUpdate(double range, double coneReach, NocConfig.ZeroHealthMode zeroHealthMode, boolean erase) {
            this.range = range;
            this.coneReach = coneReach;
            this.zeroHealthMode = zeroHealthMode != null ? zeroHealthMode : NocConfig.ZeroHealthMode.OFF;
            this.erase = erase;
        }

        RangeUpdate(double range, double coneReach) {
            this(range, coneReach, NocConfig.zeroHealthMode(), NocConfig.eraseEnabled());
        }

        double range() { return range; }
        double coneReach() { return coneReach; }
        NocConfig.ZeroHealthMode zeroHealthMode() { return zeroHealthMode; }
        boolean zeroHealth() { return zeroHealthMode.isEnabled(); }
        boolean erase() { return erase; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeDouble(range);
            buffer.writeDouble(coneReach);
            buffer.writeByte(zeroHealthMode.id());
            buffer.writeBoolean(erase);
        }

        static RangeUpdate decode(FriendlyByteBuf buffer) {
            return new RangeUpdate(buffer.readDouble(), buffer.readDouble(),
                    NocConfig.ZeroHealthMode.fromId(buffer.readByte()), buffer.readBoolean());
        }
    }

    static final class RangeSync {
        private final double range;
        private final double coneReach;
        private final NocConfig.ZeroHealthMode zeroHealthMode;
        private final boolean erase;

        RangeSync(double range, double coneReach, NocConfig.ZeroHealthMode zeroHealthMode, boolean erase) {
            this.range = range;
            this.coneReach = coneReach;
            this.zeroHealthMode = zeroHealthMode != null ? zeroHealthMode : NocConfig.ZeroHealthMode.OFF;
            this.erase = erase;
        }

        double range() { return range; }
        double coneReach() { return coneReach; }
        NocConfig.ZeroHealthMode zeroHealthMode() { return zeroHealthMode; }
        boolean zeroHealth() { return zeroHealthMode.isEnabled(); }
        boolean erase() { return erase; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeDouble(range);
            buffer.writeDouble(coneReach);
            buffer.writeByte(zeroHealthMode.id());
            buffer.writeBoolean(erase);
        }

        static RangeSync decode(FriendlyByteBuf buffer) {
            return new RangeSync(buffer.readDouble(), buffer.readDouble(),
                    NocConfig.ZeroHealthMode.fromId(buffer.readByte()), buffer.readBoolean());
        }
    }

    static final class DeathExecSync {
        private final boolean active;
        private final UUID targetUuid;

        DeathExecSync(boolean active, UUID targetUuid) {
            this.active = active;
            this.targetUuid = targetUuid;
        }

        boolean active() { return active; }
        UUID targetUuid() { return targetUuid; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeBoolean(active);
            buffer.writeBoolean(targetUuid != null);
            if (targetUuid != null) {
                buffer.writeUUID(targetUuid);
            }
        }

        static DeathExecSync decode(FriendlyByteBuf buffer) {
            boolean active = buffer.readBoolean();
            UUID uuid = buffer.readBoolean() ? buffer.readUUID() : null;
            return new DeathExecSync(active, uuid);
        }
    }

    static final class DeathItemUse {
        private final boolean mainHand;

        DeathItemUse(boolean mainHand) {
            this.mainHand = mainHand;
        }

        boolean mainHand() { return mainHand; }

        void encode(FriendlyByteBuf buffer) {
            buffer.writeBoolean(mainHand);
        }

        static DeathItemUse decode(FriendlyByteBuf buffer) {
            return new DeathItemUse(buffer.readBoolean());
        }
    }
}
