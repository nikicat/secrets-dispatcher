// Test-only gnome-shell extension for the Tier-2 demo. The shell's accessibility
// layer (Cally) reports no element geometry, so the demo asks the shell itself
// over D-Bus. Unlike a ScreenCast, a D-Bus query lights no share indicator.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import Meta from 'gi://Meta';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

// Yields the visible actors under `root`, depth first, `root` included.
function* visibleActors(root) {
    if (!root.visible)
        return;
    yield root;
    for (const child of root.get_children())
        yield* visibleActors(child);
}

const IFACE = `
<node>
  <interface name="org.gnome.Shell.SecretsDemoLocator">
    <method name="Locate">
      <arg type="s" name="label" direction="in"/>
      <arg type="b" name="found" direction="out"/>
      <arg type="d" name="x" direction="out"/>
      <arg type="d" name="y" direction="out"/>
      <arg type="d" name="w" direction="out"/>
      <arg type="d" name="h" direction="out"/>
    </method>
    <method name="PlaceActive">
      <arg type="i" name="x" direction="in"/>
      <arg type="i" name="y" direction="in"/>
      <arg type="i" name="w" direction="in"/>
      <arg type="i" name="h" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="ClickButton">
      <arg type="s" name="label" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="Dump">
      <arg type="s" name="labels" direction="out"/>
    </method>
  </interface>
</node>`;

export default class LocatorExtension extends Extension {
    enable() {
        this._dbus = Gio.DBusExportedObject.wrapJSObject(IFACE, this);
        this._dbus.export(Gio.DBus.session, '/org/gnome/Shell/SecretsDemoLocator');
    }

    disable() {
        this._dbus?.unexport();
        this._dbus = null;
    }

    // Returns the rectangle of the clickable element with `label`, in stage
    // logical pixels. Returns found=false when no element has that label.
    Locate(label) {
        const clickable = this._clickableByLabel(label);
        if (!clickable)
            return [false, 0, 0, 0, 0];
        const [x, y] = clickable.get_transformed_position();
        const [w, h] = clickable.get_transformed_size();
        return [true, x, y, w, h];
    }

    // PlaceActive unmaximizes and moves/resizes the currently-focused window to
    // an absolute rectangle (logical px). The demo uses it to arrange its two
    // terminal windows: a Wayland client cannot position itself, but the shell
    // can. Call it right after opening a window, while it still holds focus.
    //
    // It also glides the window into place with a Clutter.Clone: snapshot the
    // window as a clone in the window layer, move the real window (hidden) to the
    // target, ease the clone from the old rect to the new (position + scale),
    // then reveal the real window and drop the clone. A clone is used rather than
    // transforming the live window actor because the WM re-syncs a window actor's
    // transform on every relayout — and the terminal reflowing to its new size
    // mid-glide clobbers it (unreliable, especially for the larger client move).
    // NOTE: this only *renders* when the session has animations on, which needs
    // hardware GL (run the VM with VM_GL=1); under software rendering mutter
    // disables all animation and the move is instant.
    PlaceActive(x, y, w, h) {
        const win = global.display.get_focus_window();
        if (!win)
            return false;
        // GNOME 48 (Ubuntu 26.04) removed Meta.Window.get_maximized(); feature-
        // detect it. The demo's freshly-opened terminals are never maximized, so
        // skipping the unmaximize where the API is gone is harmless.
        if (typeof win.get_maximized === 'function' && win.get_maximized())
            win.unmaximize(Meta.MaximizeFlags.BOTH);
        win.raise?.(); // version-guarded (raise() has churned across Meta)

        const actor = win.get_compositor_private();
        const r1 = win.get_frame_rect();
        const moved = r1.x !== x || r1.y !== y ||
            r1.width !== w || r1.height !== h;
        // Only glide when the session actually animates (hardware GL / VM_GL=1).
        // Under software rendering (CI) mutter forces animations off, so the
        // clone would just flash — place instantly, exactly as before.
        if (!actor || !moved || !St.Settings.get().enable_animations) {
            win.move_resize_frame(false, x, y, w, h);
            return true;
        }

        const clone = new Clutter.Clone({
            source: actor,
            reactive: false,
            x: r1.x,
            y: r1.y,
            width: r1.width,
            height: r1.height,
        });
        clone.set_pivot_point(0, 0);
        global.window_group.add_child(clone);
        actor.hide();
        win.move_resize_frame(false, x, y, w, h);
        clone.ease({
            x,
            y,
            scale_x: w / r1.width,
            scale_y: h / r1.height,
            duration: 600,
            mode: Clutter.AnimationMode.EASE_OUT_QUAD,
            onStopped: () => {
                actor.show();
                clone.destroy();
            },
        });
        return true;
    }

    // Activates the clickable element with `label` in the shell, so the click
    // does not depend on pointer routing or the banner's slide-in. Returns false
    // when no element has that label or it is not an St.Button.
    ClickButton(label) {
        const btn = this._clickableByLabel(label);
        try {
            if (btn instanceof St.Button) {
                btn.emit('clicked', 1); // 1 = primary; runs the action's handler
                return true;
            }
        } catch (e) {
            logError(e, 'SecretsDemoLocator.ClickButton');
        }
        return false;
    }

    // Returns one line per visible actor with text, giving the text, the
    // actor's rectangle and its class.
    Dump() {
        const lines = [];
        for (const actor of visibleActors(global.stage)) {
            const text = this._textOf(actor);
            if (!text)
                continue;
            const [x, y] = actor.get_transformed_position();
            const [w, h] = actor.get_transformed_size();
            lines.push(`${JSON.stringify(text)} @ ${Math.round(x)},${Math.round(y)} ` +
                `${Math.round(w)}x${Math.round(h)} mapped=${actor.mapped} ` +
                `reactive=${actor.reactive} ${actor.constructor.name}`);
        }
        return lines.join('\n');
    }

    // Returns the clickable ancestor of the first visible actor whose text or
    // accessible name is `label`, or null. A button that shows only an icon
    // has only an accessible name.
    _clickableByLabel(label) {
        for (const actor of visibleActors(global.stage)) {
            if (this._textOf(actor) === label || actor.accessible_name === label)
                return this._clickableAncestor(actor);
        }
        return null;
    }

    _textOf(actor) {
        if (actor instanceof St.Label)
            return actor.text;
        if (actor instanceof St.Button && typeof actor.label === 'string' && actor.label)
            return actor.label;
        return null;
    }

    _clickableAncestor(actor) {
        let a = actor;
        while (a) {
            if (a instanceof St.Button || a.reactive)
                return a;
            a = a.get_parent();
        }
        return actor;
    }
}
