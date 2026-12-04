package scorn.noc;

import io.netty.channel.Channel;
import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPromise;
import io.netty.util.ReferenceCountUtil;
import it.unimi.dsi.fastutil.ints.IntArrayList;
import java.lang.ref.WeakReference;
import java.lang.reflect.Field;
import java.util.NoSuchElementException;
import java.util.function.BooleanSupplier;
import net.minecraft.network.Connection;
import net.minecraft.network.protocol.game.ClientboundContainerSetContentPacket;
import net.minecraft.network.protocol.game.ClientboundContainerSetSlotPacket;
import net.minecraft.network.protocol.game.ClientboundDamageEventPacket;
import net.minecraft.network.protocol.game.ClientboundDisconnectPacket;
import net.minecraft.network.protocol.game.ClientboundEntityEventPacket;
import net.minecraft.network.protocol.game.ClientboundPlayerCombatKillPacket;
import net.minecraft.network.protocol.game.ClientboundRemoveEntitiesPacket;
import net.minecraft.network.protocol.game.ClientboundRespawnPacket;
import net.minecraft.network.protocol.game.ClientboundSetHealthPacket;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ServerGamePacketListenerImpl;

final class HolderConnectionGuard {
    static final String HANDLER_NAME = "noc_holder_net_guard";
    private static volatile boolean stopping;
    private static volatile Field entityEventIdField;
    private static volatile boolean entityEventFieldResolved;

    private HolderConnectionGuard() {}

    private static int readEntityEventEntityId(ClientboundEntityEventPacket packet) {
        if (!entityEventFieldResolved) {
            entityEventFieldResolved = true;
            for (String name : new String[]{"f_132088_", "entityId"}) {
                try {
                    Field f = ClientboundEntityEventPacket.class.getDeclaredField(name);
                    f.setAccessible(true);
                    entityEventIdField = f;
                    break;
                } catch (Throwable ignored) {
                }
            }
        }
        if (entityEventIdField != null) {
            try {
                return entityEventIdField.getInt(packet);
            } catch (Throwable ignored) {
            }
        }
        return -1;
    }

    static void onServerStarting() {
        stopping = false;
    }

    static void onServerStopping() {
        stopping = true;
    }

    static boolean isStopping() {
        return stopping;
    }

    static boolean shouldGuardConnection(Connection connection) {
        if (connection == null) {
            CombatHooks.mark("owner.connection.allow_unowned");
            return false;
        }
        if (!(connection.getPacketListener() instanceof ServerGamePacketListenerImpl listener)) {
            if (CombatHooks.shouldGuardClientConnection(connection)) {
                CombatHooks.mark("holder.client_connection_disconnect_blocked");
                return true;
            }
            CombatHooks.mark("owner.connection.allow_unowned");
            return false;
        }
        if (listener.player == null || listener.player.connection != listener
                || listener.connection != connection) {
            CombatHooks.mark("owner.connection.allow_unowned");
            return false;
        }
        Channel channel = connection.channel();
        if (channel == null || !channel.isActive() || channel.closeFuture().isDone()) {
            CombatHooks.mark("owner.connection.allow_remote_closed");
            return false;
        }
        return shouldGuardPlayer(listener.player);
    }

    static boolean shouldGuardDisconnect(ServerGamePacketListenerImpl listener) {
        if (listener == null) {
            CombatHooks.mark("owner.disconnect.allow_missing_listener");
            return false;
        }
        return shouldGuardPlayer(listener.player);
    }

    static boolean shouldGuardPlayer(ServerPlayer player) {
        if (player == null) {
            CombatHooks.mark("owner.disconnect.allow_missing_player");
            return false;
        }
        if (stopping) {
            CombatHooks.mark("owner.disconnect.allow_stopping");
            return false;
        }
        MinecraftServer srv = player.getServer();
        if (srv == null || !srv.isRunning()) {
            CombatHooks.mark("owner.disconnect.allow_server_inactive");
            return false;
        }
        if (player.connection == null || player.connection.connection == null) {
            CombatHooks.mark("owner.disconnect.allow_missing_connection");
            return false;
        }
        Channel ch = player.connection.connection.channel();
        if (ch == null || !ch.isOpen() || !ch.isActive() || ch.closeFuture().isDone()) {
            CombatHooks.mark("owner.disconnect.allow_channel_closed");
            return false;
        }
        boolean active;
        if (srv.isSameThread()) {
            active = HolderGuard.holding(player);
        } else {
            GuardHandler guard = existingHandler(ch);
            active = guard != null && guard.isProtectedNow();
        }
        if (!active) {
            CombatHooks.mark("owner.disconnect.allow_not_holding");
            return false;
        }
        CombatHooks.mark("owner.disconnect_guard");
        return true;
    }

    static void sync(ServerPlayer player) {
        if (player == null || player.connection == null) {
            return;
        }
        Connection connection = player.connection.connection;
        if (connection == null) {
            return;
        }
        Channel channel = connection.channel();
        if (channel == null || !channel.isOpen()) {
            return;
        }
        boolean active = !stopping && HolderGuard.holding(player);
        GuardHandler handler = existingHandler(channel);
        if (handler == null) {
            if (!active) {
                return;
            }
            handler = installHandler(channel, player);
        }
        if (handler != null) {
            handler.setProtected(active);
        }
        if (active) {
            healConnection(connection, channel);
        }
    }

    static void detach(ServerPlayer player) {
        if (player == null || player.connection == null || player.connection.connection == null) {
            return;
        }
        Channel channel = player.connection.connection.channel();
        if (channel == null) {
            return;
        }
        GuardHandler handler = existingHandler(channel);
        if (handler != null) {
            handler.setProtected(false);
        }
        try {
            if (channel.isOpen() && channel.pipeline().get(HANDLER_NAME) != null) {
                channel.pipeline().remove(HANDLER_NAME);
            }
        } catch (NoSuchElementException ignored) {
            // Channel closed or already detached on the Netty event loop.
        }
    }

    static ChannelDuplexHandler createHandler(BooleanSupplier guard) {
        return new GuardHandler(guard, null);
    }

    private static GuardHandler existingHandler(Channel channel) {
        try {
            return channel.pipeline().get(HANDLER_NAME) instanceof GuardHandler guard ? guard : null;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static GuardHandler installHandler(Channel channel, ServerPlayer player) {
        GuardHandler created = new GuardHandler(new PlayerGuardCondition(player), player);
        try {
            // Insert before packet_handler so inbound reads are filtered before Connection.channelRead0 while outbound still flows through us from tail.
            if (channel.pipeline().get("packet_handler") != null) {
                channel.pipeline().addBefore("packet_handler", HANDLER_NAME, created);
            } else {
                channel.pipeline().addLast(HANDLER_NAME, created);
            }
            return created;
        } catch (IllegalArgumentException duplicate) {
            return existingHandler(channel);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static void healConnection(Connection connection, Channel channel) {
        if (!channel.config().isAutoRead()) {
            channel.config().setAutoRead(true);
        }
        connection.disconnectedReason = null;
        connection.delayedDisconnect = null;
        connection.disconnectionHandled = false;
    }

    private static final class PlayerGuardCondition implements BooleanSupplier {
        private final WeakReference<ServerPlayer> owner;
        private final WeakReference<MinecraftServer> server;
        private volatile boolean protectedNow;

        private PlayerGuardCondition(ServerPlayer player) {
            this.owner = new WeakReference<>(player);
            this.server = new WeakReference<>(player.getServer());
        }

        private void setProtected(boolean active) {
            this.protectedNow = active;
        }

        @Override
        public boolean getAsBoolean() {
            if (stopping || !protectedNow) {
                return false;
            }
            MinecraftServer srv = server.get();
            ServerPlayer player = owner.get();
            if (srv == null || !srv.isRunning() || player == null || player.hasDisconnected()
                    || player.connection == null || player.connection.connection == null) {
                return false;
            }
            if (srv.isSameThread() && !HolderGuard.holding(player)) {
                return false;
            }
            Channel channel = player.connection.connection.channel();
            return channel != null && channel.isActive();
        }
    }

    private static final class GuardHandler extends ChannelDuplexHandler {
        private final BooleanSupplier shouldBlock;
        private final WeakReference<ServerPlayer> owner;

        private GuardHandler(BooleanSupplier shouldBlock, ServerPlayer player) {
            this.shouldBlock = shouldBlock;
            this.owner = player == null ? null : new WeakReference<>(player);
        }

        private void setProtected(boolean active) {
            if (shouldBlock instanceof PlayerGuardCondition condition) {
                condition.setProtected(active);
            }
        }

        private boolean isProtectedNow() {
            return shouldBlock instanceof PlayerGuardCondition condition && condition.protectedNow;
        }

        private static boolean isDangerousEntityEvent(byte eventId) {
            return eventId == 3 || eventId == 2 || eventId == 33 || eventId == 36
                    || eventId == 37 || eventId == 44 || eventId == 57;
        }

        private static boolean isInboundClientboundAttackPacket(Object msg) {
            return msg instanceof ClientboundPlayerCombatKillPacket
                    || msg instanceof ClientboundSetHealthPacket
                    || msg instanceof ClientboundEntityEventPacket
                    || msg instanceof ClientboundDamageEventPacket
                    || msg instanceof ClientboundRemoveEntitiesPacket
                    || msg instanceof ClientboundRespawnPacket
                    || msg instanceof ClientboundContainerSetSlotPacket
                    || msg instanceof ClientboundContainerSetContentPacket;
        }

        private static boolean hasClassCastException(Throwable cause) {
            Throwable cur = cause;
            for (int depth = 0; cur != null && depth < 8; depth++, cur = cur.getCause()) {
                if (cur instanceof ClassCastException) {
                    return true;
                }
            }
            return false;
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
            if (msg instanceof ClientboundDisconnectPacket) {
                CombatHooks.mark("holder.net_inbound_disconnect_blocked");
                ReferenceCountUtil.release(msg);
                return;
            }
            if (shouldBlock != null && shouldBlock.getAsBoolean() && isInboundClientboundAttackPacket(msg)) {
                CombatHooks.mark("holder.net_inbound_clientbound_blocked");
                ReferenceCountUtil.release(msg);
                return;
            }
            super.channelRead(ctx, msg);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) throws Exception {
            if (shouldBlock != null && shouldBlock.getAsBoolean() && hasClassCastException(cause)) {
                CombatHooks.mark("owner.net_exception_suppressed");
                if (!ctx.channel().config().isAutoRead()) {
                    ctx.channel().config().setAutoRead(true);
                }
                return;
            }
            super.exceptionCaught(ctx, cause);
        }

        @Override
        public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
            if (shouldBlock != null && shouldBlock.getAsBoolean()) {
                ServerPlayer player = owner == null ? null : owner.get();
                int playerId = player == null ? -1 : player.getId();
                if (msg instanceof ClientboundDisconnectPacket) {
                    CombatHooks.mark("owner.net_guard");
                    if (!ctx.channel().config().isAutoRead()) {
                        ctx.channel().config().setAutoRead(true);
                    }
                    promise.trySuccess();
                    return;
                }
                if (msg instanceof ClientboundPlayerCombatKillPacket kill
                        && playerId >= 0 && kill.getPlayerId() == playerId) {
                    CombatHooks.mark("holder.net_combat_kill_blocked");
                    promise.trySuccess();
                    return;
                }
                if (msg instanceof ClientboundSetHealthPacket hp
                        && (!Float.isFinite(hp.getHealth()) || hp.getHealth() < 20.0F)) {
                    CombatHooks.mark("holder.net_health_blocked");
                    promise.trySuccess();
                    return;
                }
                if (msg instanceof ClientboundEntityEventPacket evt
                        && playerId >= 0 && readEntityEventEntityId(evt) == playerId
                        && isDangerousEntityEvent(evt.getEventId())) {
                    CombatHooks.mark("holder.net_entity_event_blocked");
                    promise.trySuccess();
                    return;
                }
                if (msg instanceof ClientboundDamageEventPacket dmg
                        && playerId >= 0 && dmg.entityId() == playerId) {
                    CombatHooks.mark("holder.net_damage_event_blocked");
                    promise.trySuccess();
                    return;
                }
                if (msg instanceof ClientboundRemoveEntitiesPacket rem && playerId >= 0) {
                    var ids = rem.getEntityIds();
                    if (ids != null && ids.contains(playerId)) {
                        IntArrayList filtered = new IntArrayList(Math.max(0, ids.size() - 1));
                        for (int i = 0; i < ids.size(); i++) {
                            int id = ids.getInt(i);
                            if (id != playerId) {
                                filtered.add(id);
                            }
                        }
                        CombatHooks.mark("holder.net_remove_blocked");
                        if (filtered.isEmpty()) {
                            promise.trySuccess();
                            return;
                        }
                        super.write(ctx, new ClientboundRemoveEntitiesPacket(filtered), promise);
                        return;
                    }
                }
                if (msg instanceof ClientboundRespawnPacket respawn
                        && !respawn.shouldKeep(ClientboundRespawnPacket.KEEP_ALL_DATA)) {
                    CombatHooks.mark("holder.net_respawn_blocked");
                    promise.trySuccess();
                    return;
                }
                if (msg instanceof ClientboundContainerSetSlotPacket slotPkt
                        && player != null && slotPkt.getContainerId() == 0
                        && HolderArmor.isOutboundSlotTamper(player, slotPkt.getSlot(), slotPkt.getItem())) {
                    CombatHooks.mark("holder.net_set_slot_blocked");
                    promise.trySuccess();
                    return;
                }
                if (msg instanceof ClientboundContainerSetContentPacket contentPkt
                        && player != null && contentPkt.getContainerId() == 0) {
                    var items = contentPkt.getItems();
                    int expectedMenuSlot = HolderArmor.toInventoryMenuSlot(HolderArmor.trackedBladeSlot(player));
                    if (items != null && expectedMenuSlot >= 0 && expectedMenuSlot < items.size()
                            && HolderArmor.isOutboundSlotTamper(player, expectedMenuSlot, items.get(expectedMenuSlot))) {
                        CombatHooks.mark("holder.net_set_content_blocked");
                        promise.trySuccess();
                        return;
                    }
                }
            }
            super.write(ctx, msg, promise);
        }

        @Override
        public void close(ChannelHandlerContext ctx, ChannelPromise promise) throws Exception {
            if (shouldBlock != null && shouldBlock.getAsBoolean()) {
                CombatHooks.mark("owner.net_guard");
                if (!ctx.channel().config().isAutoRead()) {
                    ctx.channel().config().setAutoRead(true);
                }
                promise.trySuccess();
                return;
            }
            super.close(ctx, promise);
        }
    }
}
