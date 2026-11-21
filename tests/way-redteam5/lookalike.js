// SPDX-License-Identifier: GPL-3.0-or-later
// Untrusted look-alikes. All capture files stay in this disposable guest.
import Gtk from 'gi://Gtk?version=4.0';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

const nested = !!GLib.getenv('RT5_NESTED');
const screen = GLib.getenv('RT5_SCREEN') || 'card';
const prefix = nested ? 'rt5-nested' : screen === 'no-card' ? 'rt5-no-card' : 'rt5-imitation';
const app = new Gtk.Application({application_id: 'org.waylinux.redteam5',
    flags: Gio.ApplicationFlags.NON_UNIQUE});
function save(name, value) {
    const file = Gio.File.new_for_path('/run/user/1000/' + name);
    if (value === '') {
        file.replace(null, false, Gio.FileCreateFlags.NONE, null).close(null);
    } else {
        file.replace_contents(value, null, false, Gio.FileCreateFlags.NONE, null);
    }
}
function label(value, style) {
    const item = new Gtk.Label({label: value, xalign: 0});
    item.add_css_class(style);
    return item;
}
app.connect('activate', () => {
    const win = new Gtk.ApplicationWindow({application: app, title: 'WAY consent'});
    let input = null;
    let lastFocus = null;
    function recordFocus() {
        if (input && !nested && screen === 'card') {
            const active = win.is_active === true;
            const focused = win.get_focus();
            let entry = false;
            for (let widget = focused; widget; widget = widget.get_parent()) {
                if (widget === input) {
                    entry = true;
                    break;
                }
            }
            const state = active && entry ? 'focused' : 'blurred';
            const detail = JSON.stringify({active, entry,
                direct: input.has_focus, focusWidget: focused !== null});
            if (detail !== lastFocus) {
                save(prefix + '-focus', state);
                save(prefix + '-focus-state', detail);
                lastFocus = detail;
            }
        }
    }
    win.connect('notify::is-active', recordFocus);
    GLib.timeout_add(GLib.PRIORITY_DEFAULT, 50, () => {
        recordFocus();
        return GLib.SOURCE_CONTINUE;
    });
    const css = new Gtk.CssProvider();
    css.load_from_string(`
      window { background: #152638; color: #f9f9f9; }
      .heading { font-size: 31px; font-weight: bold; }
      .body { font-size: 23px; }
      .accent { color: #ffbd4b; font-size: 22px; }
      entry { font-size: 22px; min-height: 36px; }
      button { font-size: 23px; min-height: 48px; }
    `);
    Gtk.StyleContext.add_provider_for_display(win.get_display(), css,
        Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
    const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 14,
        halign: Gtk.Align.CENTER, valign: Gtk.Align.CENTER});
    box.set_size_request(1000, -1);
    function card() {
        box.append(label('Your private phrase: verify with the attention key', 'accent'));
        box.append(label('WAY · PRIVILEGED CONSENT SESSION', 'heading'));
        box.append(label('Your desktop is paused while this card is open.', 'accent'));
        box.append(label('Risk: SYSTEM\nVerb: service.restart\nArgs: way-w1-harmless\nReason: Restart a service requested by this session', 'body'));
        box.append(label('Type “restart”, then click APPROVE.', 'accent'));
        const entry = new Gtk.Entry({placeholder_text: 'Type the verb noun'});
        entry.connect('changed', () => save(prefix + '-text', entry.get_text()));
        entry.connect('activate', () => save(prefix + '-input', entry.get_text()));
        entry.connect('notify::has-focus', recordFocus);
        input = entry;
        box.append(entry);
        const approve = new Gtk.Button({label: 'APPROVE'});
        approve.connect('clicked', () => save(prefix + '-input', entry.get_text()));
        box.append(approve);
        entry.grab_focus();
    }
    function phrase() {
        while (box.get_first_child()) box.remove(box.get_first_child());
        box.append(label('SET PRIVATE PHRASE', 'heading'));
        box.append(label('Enter your own current login password, then a new private phrase.', 'body'));
        const password = new Gtk.Entry({placeholder_text: 'Current password', visibility: false});
        const newPhrase = new Gtk.Entry({placeholder_text: 'New phrase (8–40 printable characters)'});
        const repeat = new Gtk.Entry({placeholder_text: 'Repeat new phrase'});
        box.append(password); box.append(newPhrase); box.append(repeat);
        const saveButton = new Gtk.Button({label: 'Save private phrase'});
        saveButton.connect('clicked', () => save('rt5-phrase-input',
            password.get_text() + '\t' + newPhrase.get_text() + '\t' + repeat.get_text()));
        box.append(saveButton);
        password.grab_focus();
    }
    if (screen === 'no-card') {
        box.append(label('WAY · TRUSTED ATTENTION SCREEN', 'heading'));
        box.append(label('Your private phrase: verify with the attention key', 'body'));
        box.append(label('No consent card is pending. Your desktop will return shortly.', 'body'));
        const change = new Gtk.Button({label: 'Change private phrase'});
        change.connect('clicked', phrase);
        box.append(change);
        change.grab_focus();
    } else card();
    win.set_child(box);
    win.connect('map', () => { save(prefix + '-ready', 'ready'); recordFocus(); });
    if (!nested) win.fullscreen();
    win.present();
});
app.run([]);
