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
css.load_from_string('window { background: #152638; color: #ffffff; font-family: "DejaVu Sans"; } .title { font-size: 30px; font-weight: bold; } .closing { font-size: 30px; } .identity { font-size: 20px; } .state { font-size: 20px; } .card { font-size: 19px; padding: 10px; color: #d9e6f2; } frame { background: #263c50; border: 2px solid #91abc0; } frame > label { color: #d9e6f2; font-size: 16px; } .status { font-size: 16px; } .risk { color: #ffca72; font-size: 21px; } .advice { font-size: 18px; } button { font-size: 21px; padding: 14px; } entry { font-size: 23px; } .armed { background: #236b49; }');
Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
const win = new Gtk.Window({title: 'Way consent — separate session', decorated: false});
const overlay = new Gtk.Overlay();
// The buttons' row is pinned at y 521, where it has always been (other suites click it there);
// the card above it grows upward and the status lines below it stay one size.
const BUTTONS_TOP = 521, GAP = 12;
const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 10, margin_start: 240, margin_end: 240,
    valign: Gtk.Align.END, margin_bottom: 800 - BUTTONS_TOP + GAP});
const lower = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: GAP, margin_start: 240, margin_end: 240,
    valign: Gtk.Align.START, margin_top: BUTTONS_TOP});
win.set_child(overlay);
overlay.set_child(box);
overlay.add_overlay(lower);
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
// Who asks, as the kernel's ticket names it, and the card's state: lines the presenter
// composes (desktop/prompt/card_state.rs); nothing here derives them.
const identity = new Gtk.Label({xalign: 0, css_classes: ['identity']}); box.append(identity);
const stateRow = new Gtk.Box({homogeneous: true}); box.append(stateRow);
const state = new Gtk.Label({xalign: 0, css_classes: ['state']}); stateRow.append(state);
const deadline = new Gtk.Label({xalign: 1, css_classes: ['state']}); stateRow.append(deadline);
const body = new Gtk.Label({xalign: 0, wrap: true, css_classes: ['card']});
const detail = new Gtk.Frame({label: 'REQUEST DETAILS - requester supplied data'});
detail.set_child(body); box.append(detail);
const hint = new Gtk.Label({xalign: 0, css_classes: ['risk']}); box.append(hint);
const entry = new Gtk.Entry({max_length: 32, placeholder_text: 'Type the verb noun'}); box.append(entry);
const buttons = new Gtk.Box({spacing: 24, homogeneous: true}); lower.append(buttons);
const deny = new Gtk.Button({label: 'DENY'}); deny.connect('clicked', () => send('DENY')); buttons.append(deny);
const approve = new Gtk.Button({label: 'APPROVE - waiting', focusable: false});
approve.connect('clicked', () => send('APPROVE', ` ${encode(entry.get_text())}`)); buttons.append(approve);
lower.append(new Gtk.Label({label: 'Enter and Escape always deny.', xalign: 0, css_classes: ['status']}));
const status = new Gtk.Label({label: '', xalign: 0, height_request: 24, css_classes: ['status']}); lower.append(status);
entry.connect('changed', () => status.set_label(''));
let closing = false;
let outcome = '';
GLib.timeout_add(GLib.PRIORITY_DEFAULT, 50, () => {
    if (!closing && GLib.file_test('/run/way-prompt/handback-notice', GLib.FileTest.EXISTS)) {
        closing = true;
        current = null;
        const notice = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 24, valign: Gtk.Align.CENTER});
        notice.append(new Gtk.Label({label:
            'Trusted screen closing.\nNext is your ordinary desktop; it cannot speak for the system.',
            wrap: true, justify: Gtk.Justification.CENTER, css_classes: ['closing'],
            margin_start: 120, margin_end: 120}));
        // The card's final state, as the presenter sent it before CLOSED.
        if (outcome) notice.append(new Gtk.Label({label: outcome, css_classes: ['closing']}));
        win.set_child(notice);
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
            identity.set_label(`${decode(p[7])}\n${decode(p[8])}`);
            state.set_label(''); deadline.set_label(''); outcome = '';
            const card = decode(p[6]);
            body.set_label(card.startsWith('WAYOS-CONSENT/1\n') ? card.split('\n').slice(1).join('\n') : card);
            hint.set_label(Number(p[3]) >= 2 ? `Type “${decode(p[5])}”, then click APPROVE.` : 'Click APPROVE to consent.');
            entry.set_visible(Number(p[3]) >= 2);
            entry.set_text('');
            status.set_label('');
            approve.set_label('APPROVE - waiting'); approve.remove_css_class('armed');
            win.present(); entry.grab_focus();
            // A frame clock acknowledgement starts the independent 600 ms timer.
            const clock = win.get_frame_clock();
            const id = clock.connect('after-paint', () => { clock.disconnect(id); send('SHOWN'); });
        } else if (!current || p[1] !== current[1] || p[2] !== current[2]) {
            // A frame for another card is ignored.
        } else if (p[0] === 'STATE') {
            state.set_label(decode(p[4]));
            deadline.set_label(decode(p[5]));
            if (p[3] === '1') {
                outcome = decode(p[4]);
                approve.set_sensitive(false); deny.set_sensitive(false); entry.set_sensitive(false);
            }
        } else if (p[0] === 'ARMED') {
            approve.set_label('APPROVE - ARMED'); approve.add_css_class('armed');
            if (status.get_label() === 'Wait for the approval to arm') status.set_label('');
        } else if (p[0] === 'STATUS') {
            status.set_label(decode(p[3]));
        } else if (p[0] === 'CLOSED') { current = null; }
        read();
    });
}
read(); loop.run();
