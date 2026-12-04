package scorn.noc;

import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

final class NocturneConfigScreen extends Screen {
    NocturneConfigScreen() {
        super(Component.translatable("gui.noc.title"));
    }

    NocturneConfigScreen(Screen parent) {
        super(Component.translatable("gui.noc.title"));
        NocturneConfigScreenHost.registerParent(this, parent);
    }
}
