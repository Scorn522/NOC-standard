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
    private static final String VERSION = "2";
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
        CHANNEL.sendToServer(new RangeUpdate(NocConfig.clampRange(range), NocConfig.clampConeReach(coneReach)));
    }

    static void syncRangeToPlayer(ServerPlayer player) {
        if (player == null || player.connection == null) {
            return;
        }
        try {
            CHANNEL.send(PacketDistributor.PLAYER.with(() -> player),
                    new RangeSync(NocConfig.range(), NocConfig.coneReach()));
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

    static boolean syncToPlayer(ServerPlayer player, ServerLevel level, int id, UUID uuid, String label) {
        if (player == null || player.connection == null || level == null || uuid == null) {
            return false;
        }
        try {
            CHANNEL.send(PacketDistributor.PLAYER.with(() -> player),
                    new Removed(level.dimension().location(), id, uuid, label == null ? "" : label));
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    static boolean sync(ServerLevel level, int id, UUID uuid) {
        return sync(level, id, uuid, "");
    }

    static boolean sync(ServerLevel level, int id, UUID uuid, String label) {
        if (level.players().isEmpty()) {
            return false;
        }
        try {
            CHANNEL.send(PacketDistributor.DIMENSION.with(level::dimension),
                    new Removed(level.dimension().location(), id, uuid, label == null ? "" : label));
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    record Attack(ResourceLocation dimension, int id, UUID uuid) {
        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
            buffer.writeVarInt(id);
            buffer.writeUUID(uuid);
        }

        static Attack decode(FriendlyByteBuf buffer) {
            return new Attack(buffer.readResourceLocation(), buffer.readVarInt(), buffer.readUUID());
        }
    }

    record Removed(ResourceLocation dimension, int id, UUID uuid, String label) {
        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
            buffer.writeVarInt(id);
            buffer.writeUUID(uuid);
            buffer.writeUtf(label == null ? "" : label, 128);
        }

        static Removed decode(FriendlyByteBuf buffer) {
            return new Removed(buffer.readResourceLocation(), buffer.readVarInt(), buffer.readUUID(), buffer.readUtf(128));
        }
    }

    record Sweep(ResourceLocation dimension) {
        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
        }

        static Sweep decode(FriendlyByteBuf buffer) {
            return new Sweep(buffer.readResourceLocation());
        }
    }

    record ClearDrops(ResourceLocation dimension) {
        void encode(FriendlyByteBuf buffer) {
            buffer.writeResourceLocation(dimension);
        }

        static ClearDrops decode(FriendlyByteBuf buffer) {
            return new ClearDrops(buffer.readResourceLocation());
        }
    }

    record RangeUpdate(double range, double coneReach) {
        void encode(FriendlyByteBuf buffer) {
            buffer.writeDouble(range);
            buffer.writeDouble(coneReach);
        }

        static RangeUpdate decode(FriendlyByteBuf buffer) {
            return new RangeUpdate(buffer.readDouble(), buffer.readDouble());
        }
    }

    record RangeSync(double range, double coneReach) {
        void encode(FriendlyByteBuf buffer) {
            buffer.writeDouble(range);
            buffer.writeDouble(coneReach);
        }

        static RangeSync decode(FriendlyByteBuf buffer) {
            return new RangeSync(buffer.readDouble(), buffer.readDouble());
        }
    }
}
