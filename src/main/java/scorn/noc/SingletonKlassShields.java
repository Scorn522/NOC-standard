package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import net.minecraftforge.eventbus.ListenerList;
import net.minecraftforge.eventbus.api.IEventListener;

/**
 * Runtime hot-swap of shared singleton hot-path objects' {@code _klass} pointers onto clean
 * subclasses defined inside Nocturne's isolated class tree. This detaches live instances such
 * as {@link ListenerList} and {@code BossHealthOverlay} from bytecode hooks or JVMTI
 * redefinitions applied to the original classes without altering object identity or fields.
 */
final class SingletonKlassShields {
    private static final AtomicInteger LISTENER_LIST_SHIELDS = new AtomicInteger();
    private static final AtomicInteger LISTENER_LIST_FILTERED = new AtomicInteger();
    private static final AtomicInteger BOSS_OVERLAY_SHIELDS = new AtomicInteger();

    private static volatile boolean listenerStateInit;
    private static volatile long offListArray = -1L;
    private static volatile long offInstListeners = -1L;
    private static volatile Method instGetListenersMethod;
    private static volatile long cleanListenerListKlassWord;

    private SingletonKlassShields() {}

    static final class CleanListenerList extends ListenerList {
        private CleanListenerList() {
            super();
        }

        @Override
        public IEventListener[] getListeners(int busID) {
            return resolveCleanListeners(this, busID);
        }
    }

    private static synchronized boolean ensureListenerListState() {
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        if (u == null) {
            return false;
        }
        if (!listenerStateInit) {
            try {
                Field listsField = ListenerList.class.getDeclaredField("lists");
                offListArray = u.objectFieldOffset(listsField);

                Class<?> instCls = Class.forName(
                        "net.minecraftforge.eventbus.ListenerList$ListenerListInst",
                        false,
                        ListenerList.class.getClassLoader());
                Field listenersField = instCls.getDeclaredField("listeners");
                offInstListeners = u.objectFieldOffset(listenersField);
                Method getListeners = instCls.getDeclaredMethod("getListeners");
                getListeners.setAccessible(true);
                instGetListenersMethod = getListeners;
                listenerStateInit = true;
            } catch (Throwable ignored) {
                return false;
            }
        }
        if (cleanListenerListKlassWord == 0L) {
            Object sample = StealthReflection.allocateShellInstance(CleanListenerList.class);
            if (sample != null) {
                cleanListenerListKlassWord = StealthReflection.readOopKlass(sample);
            }
        }
        return listenerStateInit
                && offListArray >= 0L
                && offInstListeners >= 0L
                && instGetListenersMethod != null
                && cleanListenerListKlassWord != 0L;
    }

    static boolean shieldListenerList(ListenerList list) {
        if (list == null || list instanceof CleanListenerList) {
            return false;
        }
        if (list.getClass() != ListenerList.class) {
            return false;
        }
        if (!ensureListenerListState()) {
            return false;
        }
        if (!StealthReflection.writeOopKlass(list, cleanListenerListKlassWord)) {
            return false;
        }
        if (list instanceof CleanListenerList) {
            StandardNativeShield.pinObjectKlass(list, "ListenerList");
            StandardNativeShield.updatePinnedObjectKlass(list, cleanListenerListKlassWord);
            LISTENER_LIST_SHIELDS.incrementAndGet();
            CombatHooks.mark("standard.listener_list_shielded");
            return true;
        }
        return false;
    }

    static IEventListener[] resolveCleanListeners(ListenerList list, int busID) {
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        if (u == null || list == null || offListArray < 0L || busID < 0) {
            return new IEventListener[0];
        }
        Object rawLists = u.getObjectVolatile(list, offListArray);
        if (!(rawLists instanceof Object[] lists) || busID >= lists.length) {
            return new IEventListener[0];
        }
        Object inst = lists[busID];
        if (inst == null) {
            return new IEventListener[0];
        }
        IEventListener[] listeners = null;
        if (offInstListeners >= 0L) {
            Object cached = u.getObjectVolatile(inst, offInstListeners);
            if (cached instanceof IEventListener[] arr) {
                listeners = arr;
            }
        }
        if (listeners == null && instGetListenersMethod != null) {
            try {
                Object built = instGetListenersMethod.invoke(inst);
                if (built instanceof IEventListener[] arr) {
                    listeners = arr;
                }
            } catch (Throwable ignored) {
                listeners = null;
            }
        }
        if (listeners == null) {
            return new IEventListener[0];
        }
        if (!StealthDisarmEngine.hasDisarmedPrefixes() || listeners.length == 0) {
            return listeners;
        }
        boolean anyDisarmed = false;
        for (int i = 0; i < listeners.length; i++) {
            IEventListener listener = listeners[i];
            if (listener == null || StealthDisarmEngine.isEventListenerDisarmedFast(listener)) {
                anyDisarmed = true;
                break;
            }
        }
        if (!anyDisarmed) {
            return listeners;
        }
        List<IEventListener> filtered = new ArrayList<>(listeners.length);
        for (IEventListener listener : listeners) {
            if (listener != null && !StealthDisarmEngine.isEventListenerDisarmedFast(listener)) {
                filtered.add(listener);
            }
        }
        LISTENER_LIST_FILTERED.incrementAndGet();
        CombatHooks.mark("standard.listener_list_clean_shield");
        CombatHooks.mark("events.disarmed_listener_dropped");
        return filtered.toArray(new IEventListener[0]);
    }

    static boolean shieldBossHealthOverlay(Object mcObj) {
        try {
            if (mcObj == null) {
                return false;
            }
            return BossOverlayShield.shieldFromMinecraft(mcObj);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static int listenerListShieldCount() {
        return LISTENER_LIST_SHIELDS.get();
    }

    static int listenerListFilteredCount() {
        return LISTENER_LIST_FILTERED.get();
    }

    static int bossOverlayShieldCount() {
        return BOSS_OVERLAY_SHIELDS.get();
    }

    /**
     * Lazy client-only holder so dedicated server and headless test environments never touch
     * {@code net.minecraft.client.*} classes unless invoked on a live client.
     */
    static final class BossOverlayShield {
        private static volatile boolean overlayStateInit;
        private static volatile long offOverlayEvents = -1L;
        private static volatile long offOverlayMc = -1L;
        private static volatile Method drawBarMethod;
        private static volatile long cleanOverlayKlassWord;

        private BossOverlayShield() {}

        static final class CleanBossHealthOverlay
                extends net.minecraft.client.gui.components.BossHealthOverlay {
            private CleanBossHealthOverlay() {
                super(null);
            }

            @Override
            public void render(net.minecraft.client.gui.GuiGraphics graphics) {
                renderCleanBossOverlay(this, graphics);
            }
        }

        private static synchronized boolean ensureOverlayState() {
            sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
            if (u == null) {
                return false;
            }
            if (!overlayStateInit) {
                try {
                    Class<?> overlayCls = net.minecraft.client.gui.components.BossHealthOverlay.class;
                    Field eventsField = resolveDeclaredField(overlayCls, "f_93699_", "events");
                    Field mcField = resolveDeclaredField(overlayCls, "f_93698_", "minecraft");
                    if (eventsField == null || mcField == null) {
                        return false;
                    }
                    offOverlayEvents = u.objectFieldOffset(eventsField);
                    offOverlayMc = u.objectFieldOffset(mcField);
                    drawBarMethod = resolveDeclaredMethod(
                            overlayCls,
                            new String[]{"m_280106_", "drawBar"},
                            net.minecraft.client.gui.GuiGraphics.class,
                            int.class,
                            int.class,
                            net.minecraft.world.BossEvent.class);
                    if (drawBarMethod != null) {
                        makeAccessible(drawBarMethod);
                    }
                    overlayStateInit = true;
                } catch (Throwable ignored) {
                    return false;
                }
            }
            if (cleanOverlayKlassWord == 0L) {
                Object sample = StealthReflection.allocateShellInstance(CleanBossHealthOverlay.class);
                if (sample != null) {
                    cleanOverlayKlassWord = StealthReflection.readOopKlass(sample);
                }
            }
            return overlayStateInit
                    && offOverlayEvents >= 0L
                    && offOverlayMc >= 0L
                    && cleanOverlayKlassWord != 0L;
        }

        private static void makeAccessible(java.lang.reflect.AccessibleObject member) {
            if (member == null) {
                return;
            }
            try {
                member.setAccessible(true);
            } catch (Throwable ignored) {
                StandardHotSpotProber.forceAccessible(member);
            }
        }

        private static Field resolveDeclaredField(Class<?> cls, String srg, String mcp) {
            for (String name : new String[]{srg, mcp}) {
                try {
                    Field f = cls.getDeclaredField(name);
                    makeAccessible(f);
                    return f;
                } catch (Throwable ignored) {
                }
            }
            return null;
        }

        private static Method resolveDeclaredMethod(
                Class<?> cls, String[] names, Class<?>... params) {
            for (String name : names) {
                try {
                    Method m = cls.getDeclaredMethod(name, params);
                    makeAccessible(m);
                    return m;
                } catch (Throwable ignored) {
                }
            }
            return null;
        }

        static boolean shieldFromMinecraft(Object mcObj) {
            if (!(mcObj instanceof net.minecraft.client.Minecraft mc) || mc.gui == null) {
                return false;
            }
            net.minecraft.client.gui.components.BossHealthOverlay overlay = mc.gui.getBossOverlay();
            if (overlay == null || overlay instanceof CleanBossHealthOverlay) {
                return false;
            }
            if (overlay.getClass() != net.minecraft.client.gui.components.BossHealthOverlay.class) {
                return false;
            }
            if (!ensureOverlayState()) {
                return false;
            }
            if (!StealthReflection.writeOopKlass(overlay, cleanOverlayKlassWord)) {
                return false;
            }
            if (overlay instanceof CleanBossHealthOverlay) {
                StandardNativeShield.pinObjectKlass(overlay, "BossHealthOverlay");
                StandardNativeShield.updatePinnedObjectKlass(overlay, cleanOverlayKlassWord);
                BOSS_OVERLAY_SHIELDS.incrementAndGet();
                CombatHooks.mark("standard.boss_overlay_shielded");
                return true;
            }
            return false;
        }

        @SuppressWarnings("unchecked")
        private static void renderCleanBossOverlay(
                CleanBossHealthOverlay overlay,
                net.minecraft.client.gui.GuiGraphics graphics) {
            if (overlay == null || graphics == null) {
                return;
            }
            sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
            if (u == null || offOverlayEvents < 0L || offOverlayMc < 0L) {
                return;
            }
            Object rawEvents = u.getObject(overlay, offOverlayEvents);
            ClientIsolation.pruneBossOverlayMap(rawEvents);
            if (!(rawEvents instanceof Map<?, ?> map) || map.isEmpty()) {
                return;
            }
            Object rawMc = u.getObject(overlay, offOverlayMc);
            if (!(rawMc instanceof net.minecraft.client.Minecraft mc) || mc.font == null) {
                return;
            }
            int width = graphics.guiWidth();
            int y = 12;
            int maxHeight = graphics.guiHeight() / 3;
            try {
                for (Object val : map.values()) {
                    if (!(val instanceof net.minecraft.client.gui.components.LerpingBossEvent boss)) {
                        continue;
                    }
                    int x = width / 2 - 91;
                    var event = net.minecraftforge.client.ForgeHooksClient.onCustomizeBossEventProgress(
                            graphics,
                            mc.getWindow(),
                            boss,
                            x,
                            y,
                            10 + 9);
                    if (!event.isCanceled()) {
                        if (drawBarMethod != null) {
                            try {
                                drawBarMethod.invoke(overlay, graphics, x, y, boss);
                            } catch (Throwable t) {
                                HotSpotFlagShield.defuseNullPointerException(t);
                            }
                        }
                        net.minecraft.network.chat.Component title = boss.getName();
                        if (title != null) {
                            int titleWidth = mc.font.width(title);
                            int titleX = width / 2 - titleWidth / 2;
                            int titleY = y - 9;
                            graphics.drawString(mc.font, title, titleX, titleY, 0xFFFFFF);
                        }
                    }
                    y += event.getIncrement();
                    if (y >= maxHeight) {
                        break;
                    }
                }
            } catch (Throwable t) {
                HotSpotFlagShield.defuseNullPointerException(t);
            }
        }
    }
}
