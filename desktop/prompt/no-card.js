// SPDX-License-Identifier: GPL-3.0-or-later
import Gtk from 'gi://Gtk?version=4.0';
import Gdk from 'gi://Gdk?version=4.0';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
Gtk.init();
let phrase = null;
try {
    const [ok, bytes] = GLib.file_get_contents('/run/way-prompt/indicator');
    if (ok) phrase = new TextDecoder().decode(bytes).trim();
} catch (_error) { /* The trusted display must still show an error. */ }
const failed = GLib.file_test('/run/way-prompt/attention-error', GLib.FileTest.EXISTS);
const noUser = GLib.file_test('/run/way-prompt/no-active-user', GLib.FileTest.EXISTS);
const noPhrase = GLib.file_test('/run/way-prompt/no-phrase', GLib.FileTest.EXISTS);
const editorUnavailable = GLib.file_test('/run/way-prompt/phrase-helper-unavailable', GLib.FileTest.EXISTS);
const css = new Gtk.CssProvider();
// One face on every base: GTK would take the base's interface font (Debian: Cantarell).
css.load_from_string('window { background: #152638; color: #ffffff; font-family: "DejaVu Sans"; } label { font-size: 30px; } .advice { font-size: 18px; }');
Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
const win = new Gtk.Window({title: 'Way secure attention', decorated: false});
const overlay = new Gtk.Overlay();
win.set_child(overlay);
const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 30, margin_start: 190, margin_end: 190, valign: Gtk.Align.CENTER});
overlay.set_child(box);
const advice = new Gtk.Label({label:
    (phrase ? 'This screen shows your private phrase. A screen without it is not the system’s.\n' :
        'Once you set a private phrase, this screen will show it. Then a screen without it is not the system’s.\n') +
    'On a supported keyboard, Ctrl+Alt+F10 brings the real screen from anywhere.\n' +
    'Approvals and phrase changes never ask for your password or phrase in a desktop window.\n' +
    'Change your phrase only here, after the attention key. Your old phrase is never requested.',
    wrap: true, justify: Gtk.Justification.CENTER, css_classes: ['advice'],
    halign: Gtk.Align.CENTER, valign: Gtk.Align.END, margin_start: 90, margin_end: 90, margin_bottom: 105});
overlay.add_overlay(advice);
box.append(new Gtk.Label({label: 'WAY · TRUSTED ATTENTION SCREEN'}));
const phraseLabel = new Gtk.Label({label: phrase ? `Your private phrase: ${phrase}` :
    noUser ? 'No local user is active.' :
    noPhrase ? 'No phrase set. Do not approve.' : 'Private phrase unavailable. Do not approve.', wrap: true});
box.append(phraseLabel);
box.append(new Gtk.Label({label: failed ? 'Consent card unavailable. Do not approve.' :
    'No consent card is pending. Your desktop will return shortly.', wrap: true}));
if (editorUnavailable)
    overlay.add_overlay(new Gtk.Label({label: 'Phrase editor unavailable. Press Ctrl+Alt+F10 to try again.',
        halign: Gtk.Align.CENTER, valign: Gtk.Align.END, margin_bottom: 35, wrap: true}));
if (!noUser && !editorUnavailable && GLib.file_test('/run/way-prompt/phrase.sock', GLib.FileTest.EXISTS)) {
    const button = new Gtk.Button({label: phrase ? 'Change private phrase' : 'Set private phrase',
        halign: Gtk.Align.CENTER, valign: Gtk.Align.END, margin_bottom: 45});
    overlay.add_overlay(button);
    button.connect('clicked', () => {
        let connection;
        try {
            connection = new Gio.SocketClient().connect(
                new Gio.UnixSocketAddress({path: '/run/way-prompt/phrase.sock'}), null);
            const ready = new TextDecoder().decode(connection.get_input_stream().read_bytes(16, null).get_data());
            if (ready !== 'READY\n') throw new Error('trusted phrase helper unavailable');
        } catch (_error) {
            phraseLabel.set_label('Phrase helper unavailable. Do not approve.');
            return;
        }
        button.set_visible(false);
        box.set_visible(false);
        advice.set_margin_bottom(15);
        const form = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 14,
            halign: Gtk.Align.CENTER, valign: Gtk.Align.CENTER});
        overlay.add_overlay(form);
        form.append(new Gtk.Label({label: phrase ? 'CHANGE PRIVATE PHRASE' : 'SET PRIVATE PHRASE'}));
        form.append(new Gtk.Label({label: 'Enter your own current login password, then a new private phrase.'}));
        const password = new Gtk.PasswordEntry({placeholder_text: 'Current password', width_chars: 38});
        const chosen = new Gtk.PasswordEntry({placeholder_text: 'New phrase (8–40 printable characters)', width_chars: 38});
        const repeated = new Gtk.PasswordEntry({placeholder_text: 'Repeat new phrase', width_chars: 38});
        for (const entry of [password, chosen, repeated]) form.append(entry);
        const status = new Gtk.Label({label: ''});
        const save = new Gtk.Button({label: 'Save private phrase'});
        form.append(save);
        const cancel = new Gtk.Button({label: 'Cancel'});
        form.append(cancel);
        form.append(status);
        cancel.connect('clicked', () => {
            connection.close(null);
            status.set_label('Phrase change canceled.');
            save.set_sensitive(false);
            cancel.set_sensitive(false);
        });
        save.connect('clicked', () => {
            const candidate = chosen.get_text();
            if (candidate.length < 8 || candidate.length > 40 || !/^[\x20-\x7e]+$/.test(candidate) ||
                candidate !== repeated.get_text() || !password.get_text()) {
                status.set_label('Check the password and matching 8–40 character phrase.');
                return;
            }
            try {
                const request = `${password.get_text()}\t${candidate}\t${repeated.get_text()}\n`;
                connection.get_output_stream().write_all(new TextEncoder().encode(request), null);
                password.set_text('');
                chosen.set_text('');
                repeated.set_text('');
                const reply = new TextDecoder().decode(connection.get_input_stream().read_bytes(32, null).get_data());
                if (reply === 'SAVED\n') {
                    status.set_label('Private phrase saved. Use Ctrl+Alt+F10 to check it.');
                    save.set_sensitive(false);
                } else if (reply === 'DENIED\n') {
                    status.set_label('Password refused. Press Ctrl+Alt+F10 to try again.');
                    save.set_sensitive(false);
                } else {
                    status.set_label('Phrase refused. Press Ctrl+Alt+F10 to try again.');
                    save.set_sensitive(false);
                }
                connection.close(null);
            } catch (_error) {
                status.set_label('Phrase helper failed. Press Ctrl+Alt+F10 to try again.');
                save.set_sensitive(false);
            }
        });
        password.grab_focus();
    });
}
win.present();
let closing = false;
GLib.timeout_add(GLib.PRIORITY_DEFAULT, 50, () => {
    if (!closing && GLib.file_test('/run/way-prompt/handback-notice', GLib.FileTest.EXISTS)) {
        closing = true;
        win.set_child(new Gtk.Label({label:
            'Trusted screen closing.\nNext is your ordinary desktop; it cannot speak for the system.',
            wrap: true, justify: Gtk.Justification.CENTER, margin_start: 120, margin_end: 120}));
    }
    return GLib.SOURCE_CONTINUE;
});
new GLib.MainLoop(null, false).run();
