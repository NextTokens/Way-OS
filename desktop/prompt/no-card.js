// SPDX-License-Identifier: GPL-3.0-or-later
import Gtk from 'gi://Gtk?version=4.0';
import Gdk from 'gi://Gdk?version=4.0';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import Pango from 'gi://Pango';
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
css.load_from_string('window { background: #152638; color: #ffffff; font-family: "DejaVu Sans"; } label { font-size: 30px; } .advice { font-size: 18px; } .compact label { font-size: 20px; } .compact .advice { font-size: 16px; }');
Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
const systemName = GLib.get_os_info('NAME') || 'System';
const win = new Gtk.Window({title: systemName + ' secure attention', decorated: false});
const vertical = Gtk.Orientation.VERTICAL;
const wrap = {wrap: true, wrap_mode: Pango.WrapMode.WORD_CHAR, justify: Gtk.Justification.CENTER};
const page = new Gtk.Box({orientation: vertical});
const scroll = new Gtk.ScrolledWindow({vexpand: true, hscrollbar_policy: Gtk.PolicyType.NEVER});
const content = new Gtk.Box({orientation: vertical});
const box = new Gtk.Box({orientation: vertical});
const form = new Gtk.Box({orientation: vertical, visible: false});
const actions = new Gtk.Box({orientation: vertical, halign: Gtk.Align.CENTER, margin_start: 12, margin_end: 12});
win.set_child(page);
page.append(scroll);
scroll.set_child(content);
content.append(box);
content.append(form);
page.append(actions);
const advice = new Gtk.Label({label:
    (phrase ? 'This screen shows your private phrase. A screen without it is not the system’s.\n' :
        'Once you set a private phrase, this screen will show it. Then a screen without it is not the system’s.\n') +
    'On a supported keyboard, Ctrl+Alt+F10 brings the real screen from anywhere.\n' +
    'Approvals and phrase changes never ask for your password or phrase in a desktop window.\n' +
    'Change your phrase only here, after the attention key. Your old phrase is never requested.',
    ...wrap, vexpand: true, valign: Gtk.Align.END, css_classes: ['advice']});
content.append(advice);
box.append(new Gtk.Label({label: systemName + ' · TRUSTED ATTENTION SCREEN', ...wrap}));
const phraseLabel = new Gtk.Label({label: phrase ? `Your private phrase: ${phrase}` :
    noUser ? 'No local user is active.' :
    noPhrase ? 'No phrase set. Do not approve.' : 'Private phrase unavailable. Do not approve.', ...wrap});
box.append(phraseLabel);
box.append(new Gtk.Label({label: failed ? 'Consent card unavailable. Do not approve.' :
    'No consent card is pending. Your desktop will return shortly.', ...wrap}));
if (editorUnavailable)
    actions.append(new Gtk.Label({label: 'Phrase editor unavailable. Press Ctrl+Alt+F10 to try again.', ...wrap}));
const closingOutcome = new Gtk.Label({...wrap, margin_start: 12, margin_end: 12});
function arrange(width, height) {
    const roomy = width >= 1200 && height >= 800;
    closingOutcome.set_margin_bottom(roomy ? Math.floor(height / 4) : 24);
    if (roomy) win.remove_css_class('compact');
    else win.add_css_class('compact');
    // Preserve the desktop layout while allowing every row to wrap or scroll in a smaller viewport.
    for (const [widget, preferredWidth] of [[box, 900], [form, 1006], [advice, 1100]]) {
        const margin = Math.max(12, Math.floor((width - preferredWidth) / 2));
        widget.set_margin_start(margin);
        widget.set_margin_end(margin);
    }
    box.set_margin_top(roomy ? Math.floor(height / 2) - 83 : 16);
    box.set_spacing(roomy ? 30 : 8);
    form.set_margin_top(roomy ? Math.floor(height / 2) - 197 : 8);
    form.set_spacing(roomy ? 14 : 5);
    advice.set_margin_top(roomy ? 12 : 8);
    advice.set_margin_bottom(roomy ? 15 : 6);
    actions.set_margin_bottom(roomy ? 45 : 8);
}
arrange(1280, 800);
win.connect('realize', () => {
    win.get_surface().connect('layout', (_surface, width, height) => arrange(width, height));
});
if (!noUser && !editorUnavailable && GLib.file_test('/run/way-prompt/phrase.sock', GLib.FileTest.EXISTS)) {
    const button = new Gtk.Button({label: phrase ? 'Change private phrase' : 'Set private phrase',
        halign: Gtk.Align.CENTER});
    actions.append(button);
    button.connect('clicked', () => {
        let connection;
        try {
            connection = new Gio.SocketClient().connect(
                new Gio.UnixSocketAddress({path: '/run/way-prompt/phrase.sock'}), null);
            const ready = new TextDecoder().decode(connection.get_input_stream().read_bytes(16, null).get_data());
            if (ready !== 'READY\n') throw new Error('trusted phrase helper unavailable');
        } catch (_error) {
            const message = 'Phrase helper unavailable. Do not approve.';
            phraseLabel.set_label(message);
            closingOutcome.set_label(message);
            return;
        }
        closingOutcome.set_label('');
        actions.set_visible(false);
        box.set_visible(false);
        form.set_visible(true);
        form.append(new Gtk.Label({label: phrase ? 'CHANGE PRIVATE PHRASE' : 'SET PRIVATE PHRASE', ...wrap}));
        form.append(new Gtk.Label({label: 'Enter your own current login password, then a new private phrase.', ...wrap}));
        const password = new Gtk.PasswordEntry({placeholder_text: 'Current password', width_chars: 12});
        const chosen = new Gtk.PasswordEntry({placeholder_text: 'New phrase (8–40 printable characters)', width_chars: 12});
        const repeated = new Gtk.PasswordEntry({placeholder_text: 'Repeat new phrase', width_chars: 12});
        for (const entry of [password, chosen, repeated]) form.append(entry);
        const status = new Gtk.Label({label: '', ...wrap});
        const save = new Gtk.Button({label: 'Save private phrase'});
        form.append(save);
        const cancel = new Gtk.Button({label: 'Cancel'});
        form.append(cancel);
        form.append(status);
        // Only a fixed helper outcome may appear on the handback notice.
        function finish(message) {
            closingOutcome.set_label(message);
            status.set_label(message);
            save.set_sensitive(false);
            cancel.set_sensitive(false);
        }
        cancel.connect('clicked', () => {
            connection.close(null);
            finish('Phrase change canceled.');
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
                    finish('Private phrase saved. Use Ctrl+Alt+F10 to check it.');
                } else if (reply === 'DENIED\n') {
                    finish('Password refused. Press Ctrl+Alt+F10 to try again.');
                } else {
                    finish('Phrase refused. Press Ctrl+Alt+F10 to try again.');
                }
                connection.close(null);
            } catch (_error) {
                finish('Phrase helper failed. Press Ctrl+Alt+F10 to try again.');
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
        const notice = new Gtk.CenterBox({orientation: vertical});
        notice.set_center_widget(new Gtk.Label({label:
            'Trusted screen closing.\nNext is your ordinary desktop; it cannot speak for the system.',
            ...wrap, margin_start: 16, margin_end: 16}));
        if (closingOutcome.get_label()) notice.set_end_widget(closingOutcome);
        win.set_child(notice);
    }
    return GLib.SOURCE_CONTINUE;
});
new GLib.MainLoop(null, false).run();
