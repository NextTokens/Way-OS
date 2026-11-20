// SPDX-License-Identifier: GPL-3.0-or-later
// Presentation only. The Rust nominee and existing C rules decide every answer.
import Gtk from 'gi://Gtk?version=4.0';
import Gdk from 'gi://Gdk?version=4.0';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
Gtk.init();
const loop = new GLib.MainLoop(null, false);
const client = new Gio.SocketClient();
const conn = client.connect(new Gio.UnixSocketAddress({path: '/run/way-prompt/ui.sock'}), null);
const input = new Gio.DataInputStream({base_stream: conn.get_input_stream()});
const output = conn.get_output_stream();
const encode = s => [...new TextEncoder().encode(s)].map(b => b.toString(16).padStart(2, '0')).join('') || '-';
const decode = s => s === '-' ? '' : new TextDecoder().decode(Uint8Array.from(s.match(/../g).map(b => parseInt(b, 16))));
const [indicatorOk, indicatorBytes] = GLib.file_get_contents('/run/way-prompt/indicator');
if (!indicatorOk) throw new Error('trusted phrase is unavailable');
const phrase = new TextDecoder().decode(indicatorBytes).trim();
let current = null;
function send(action, extra = '') {
    if (current) output.write_all(new TextEncoder().encode(`${action} ${current[1]} ${current[2]}${extra}\n`), null);
}
const css = new Gtk.CssProvider();
// One face on every base: GTK would take the base's interface font (Debian: Cantarell).
css.load_from_string('window { background: #152638; color: #ffffff; font-family: "DejaVu Sans"; } .title { font-size: 30px; font-weight: bold; } .closing { font-size: 30px; } .card { font-size: 23px; } .risk { color: #ffca72; font-size: 21px; } .advice { font-size: 18px; } button { font-size: 21px; padding: 14px; } entry { font-size: 23px; } .armed { background: #236b49; }');
Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
const win = new Gtk.Window({title: 'Way consent — separate session', decorated: false});
const overlay = new Gtk.Overlay();
const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 22, margin_start: 240, margin_end: 240, valign: Gtk.Align.CENTER});
win.set_child(overlay);
overlay.set_child(box);
overlay.add_overlay(new Gtk.Label({label: `Your private phrase: ${phrase}`, css_classes: ['risk'], wrap: true,
    halign: Gtk.Align.CENTER, valign: Gtk.Align.START, margin_top: 55}));
overlay.add_overlay(new Gtk.Label({label:
    'This screen shows your private phrase. A screen without it is not the system’s.\n' +
    'On a supported keyboard, Ctrl+Alt+F10 brings the real screen from anywhere.\n' +
    'Approvals and phrase changes never ask for your password or phrase in a desktop window.\n' +
    'Change your phrase only on the attention screen. Your old phrase is never requested.',
    wrap: true, justify: Gtk.Justification.CENTER, css_classes: ['advice'],
    halign: Gtk.Align.CENTER, valign: Gtk.Align.END, margin_start: 90, margin_end: 90, margin_bottom: 22}));
box.append(new Gtk.Label({label: 'WAY · PRIVILEGED CONSENT SESSION', css_classes: ['title']}));
box.append(new Gtk.Label({label: 'Your desktop is paused while this card is open.', css_classes: ['risk']}));
const body = new Gtk.Label({xalign: 0, wrap: true, css_classes: ['card']}); box.append(body);
const hint = new Gtk.Label({xalign: 0, css_classes: ['risk']}); box.append(hint);
const entry = new Gtk.Entry({max_length: 32, placeholder_text: 'Type the verb noun'}); box.append(entry);
const buttons = new Gtk.Box({spacing: 24, homogeneous: true}); box.append(buttons);
const deny = new Gtk.Button({label: 'DENY'}); deny.connect('clicked', () => send('DENY')); buttons.append(deny);
const approve = new Gtk.Button({label: 'APPROVE · waiting', focusable: false});
approve.connect('clicked', () => send('APPROVE', ` ${encode(entry.get_text())}`)); buttons.append(approve);
const status = new Gtk.Label({label: 'Enter and Escape always deny.', xalign: 0}); box.append(status);
let closing = false;
GLib.timeout_add(GLib.PRIORITY_DEFAULT, 50, () => {
    if (!closing && GLib.file_test('/run/way-prompt/handback-notice', GLib.FileTest.EXISTS)) {
        closing = true;
        current = null;
        win.set_child(new Gtk.Label({label:
            'Trusted screen closing.\nNext is your ordinary desktop; it cannot speak for the system.',
            wrap: true, justify: Gtk.Justification.CENTER, css_classes: ['closing'],
            margin_start: 120, margin_end: 120}));
    }
    return GLib.SOURCE_CONTINUE;
});
const keys = new Gtk.EventControllerKey({propagation_phase: Gtk.PropagationPhase.CAPTURE});
keys.connect('key-pressed', (_c, key) => {
    if ([Gdk.KEY_Return, Gdk.KEY_KP_Enter, Gdk.KEY_Escape].includes(key)) { send('DENY'); return true; }
    return false;
}); win.add_controller(keys);
win.connect('close-request', () => { send('DENY'); return true; });
function read() {
    input.read_line_async(GLib.PRIORITY_DEFAULT, null, (s, result) => {
        const [bytes] = s.read_line_finish(result);
        if (!bytes) return;
        const p = new TextDecoder().decode(bytes).split(' ');
        if (p[0] === 'CARD') {
            current = p;
            body.set_label(decode(p[6]).split('\n').slice(1).join('\n'));
            hint.set_label(Number(p[3]) >= 2 ? `Type “${decode(p[5])}”, then click APPROVE.` : 'Click APPROVE to consent.');
            entry.set_visible(Number(p[3]) >= 2);
            win.present(); entry.grab_focus();
            // A frame clock acknowledgement starts the independent 600 ms timer.
            const clock = win.get_frame_clock();
            const id = clock.connect('after-paint', () => { clock.disconnect(id); send('SHOWN'); });
        } else if (p[0] === 'ARMED') {
            approve.set_label('APPROVE'); approve.add_css_class('armed');
        } else if (p[0] === 'STATUS') {
            status.set_label('Not approved: wait for arming and type the exact noun.');
        } else if (p[0] === 'CLOSED') { current = null; }
        read();
    });
}
read(); loop.run();
