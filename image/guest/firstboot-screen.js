// SPDX-License-Identifier: GPL-3.0-or-later
// The first-boot setup screen (way-firstboot-screen.service): the serial wizard's questions on
// the VM's display. A presenter only: way-firstboot (image/firstboot.rs, root) judges every
// answer, provisions the accounts and writes /etc/way/setup. No choice has a default here either:
// each yes/no pair starts with neither button chosen, and the request carries the words.
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
// The very first step: the channel to way-firstboot arrives on descriptor 3 (the unit's start
// moved it off standard output, which is /dev/null). Take it onto a close-on-exec descriptor of
// this process alone (GUnixFDList duplicates with close-on-exec) and close 3, so nothing this
// presenter or a library in it starts can inherit it.
let channelFd = -1;
try {
    const list = new Gio.UnixFDList();
    list.append(3);
    channelFd = list.get(0);
} catch (_error) {
    channelFd = -1;
}
try { GLib.close(3); } catch (_error) { /* nothing was there to close */ }
const Gtk = (await import('gi://Gtk?version=4.0')).default;
const Gdk = (await import('gi://Gdk?version=4.0')).default;
const GdkPixbuf = (await import('gi://GdkPixbuf?version=2.0')).default;
// GLib 2.80 moved the Unix streams to GioUnix; an earlier GLib has them in Gio.
const Unix = await import('gi://GioUnix?version=2.0').then(module => module.default).catch(() => null);
const OutputStream = Unix?.OutputStream ?? Gio.UnixOutputStream;
Gtk.init();
// Requests go out on the channel the service manager connected to way-firstboot's root-only
// socket (way-firstboot-screen.service), taken above; replies come back in a file only root
// writes, "<number> <reply>", replaced whole for each one. Up to ten requests per channel.
const REPLY = '/run/way-firstboot-reply/reply';
const READY = 'WAYSETUP1 ready';
const REFUSED = {
    protocol: 'The setup service refused the request. Answer every question again.',
    choices: 'Answer each question with Yes or No. There is no default.',
    password: 'Use 12–128 printable characters for the password, without spaces or colons.',
    mismatch: 'The two passwords differ. Type the same password twice.',
    name: 'Use an unused name of 1–32 lowercase letters, digits, _ or -, beginning with a letter.',
    'second-password': 'Use 12–128 printable characters for the second password, without spaces or colons.',
    'second-mismatch': 'The second user\'s two passwords differ. Type the same password twice.',
    limit: 'Too many attempts on this screen. Use the serial console, or restart the machine.',
    oversize: 'The setup service refused a request that was too long. Use the serial console, or restart the machine.',
};
const css = new Gtk.CssProvider();
// One face on every base, as on the trusted screens (desktop/prompt/no-card.js).
css.load_from_string('window { background: #152638; color: #ffffff; font-family: "DejaVu Sans"; } ' +
    'label { font-size: 20px; } .title { font-size: 30px; } .advice { font-size: 16px; } ' +
    'button, entry { font-size: 18px; }');
Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
const systemName = GLib.get_os_info('NAME') || 'System';
const win = new Gtk.Window({title: systemName + ' first-boot setup', decorated: false});
const page = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL});
const scroll = new Gtk.ScrolledWindow({hscrollbar_policy: Gtk.PolicyType.NEVER,
    vscrollbar_policy: Gtk.PolicyType.AUTOMATIC, overlay_scrolling: false, vexpand: true});
const viewport = new Gtk.Viewport({scroll_to_focus: true});
const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 12,
    margin_start: 24, margin_end: 24, margin_top: 16, margin_bottom: 16,
    halign: Gtk.Align.CENTER, valign: Gtk.Align.CENTER});
win.set_child(page);
page.append(scroll);
scroll.set_child(viewport);
viewport.set_child(box);
const label = (text, classes = []) => new Gtk.Label({label: text, wrap: true, css_classes: classes,
    max_width_chars: 66, justify: Gtk.Justification.CENTER, halign: Gtk.Align.CENTER});
const wordmark = '/usr/share/waylinux/signature/WayOS-on-dark.svg';
if (GLib.file_test(wordmark, GLib.FileTest.IS_REGULAR)) {
    // This setup surface has a fixed dark background, before a user chooses a theme.
    const pixels = GdkPixbuf.Pixbuf.new_from_file_at_scale(wordmark, 160, 55, true);
    // Draw at native size in a wide slot; Gtk.Image reserves a square even for a wordmark.
    const wordmarkImage = new Gtk.DrawingArea({content_width: 160, content_height: 55,
        accessible_role: Gtk.AccessibleRole.IMG,
        halign: Gtk.Align.CENTER, valign: Gtk.Align.CENTER});
    wordmarkImage.set_draw_func((_area, cr, width, height) => {
        Gdk.cairo_set_source_pixbuf(cr, pixels,
            (width - pixels.get_width()) / 2, (height - pixels.get_height()) / 2);
        cr.paint();
    });
    wordmarkImage.update_property([Gtk.AccessibleProperty.LABEL], [systemName]);
    box.append(wordmarkImage);
}
box.append(label('First-boot setup', ['title']));
box.append(label('Create the local login wayuser. No password is supplied with this image.\n' +
    'AI is not configured. Questions are unavailable until you set up a provider with way-ai-setup set.'));
box.append(label('This screen appears once, before any account exists; the same questions are on the serial ' +
    'console. A later screen asking them is not the system\'s. After login, press Ctrl+Alt+F10 to set your ' +
    'private phrase: the system\'s screens show it from then on.', ['advice']));
const password = new Gtk.PasswordEntry({placeholder_text: 'Choose a password for wayuser (12+ characters)'});
const repeat = new Gtk.PasswordEntry({placeholder_text: 'Repeat password'});
box.append(password);
box.append(repeat);
// A yes/no pair: two grouped toggles, neither active; null until the person chooses.
function choice(question) {
    const row = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 12, halign: Gtk.Align.CENTER});
    row.append(label(question));
    const yes = new Gtk.ToggleButton({label: 'Yes', active: false});
    const no = new Gtk.ToggleButton({label: 'No', active: false, group: yes});
    row.append(yes);
    row.append(no);
    box.append(row);
    return {yes, no, value: () => (yes.get_active() ? 'yes' : no.get_active() ? 'no' : null)};
}
const ai = choice('Enable AI questions when a provider is configured?');
const agents = choice('Enable agent automation?');
const second = choice('Add a second local user now?');
const secondBox = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 12, visible: false});
const name = new Gtk.Entry({placeholder_text: 'Second local user name'});
const secondPassword = new Gtk.PasswordEntry({placeholder_text: 'Password for the second user (12+ characters)'});
const secondRepeat = new Gtk.PasswordEntry({placeholder_text: 'Repeat the second user\'s password'});
for (const entry of [name, secondPassword, secondRepeat]) secondBox.append(entry);
box.append(secondBox);
second.yes.connect('toggled', () => secondBox.set_visible(second.yes.get_active()));
const finish = new Gtk.Button({label: 'Finish setup', halign: Gtk.Align.CENTER, sensitive: false});
const footer = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 4,
    margin_start: 24, margin_end: 24, margin_top: 4, margin_bottom: 8});
page.append(footer);
footer.append(finish);
const status = label('Waiting for the setup service…');
footer.append(status);
const secrets = [password, repeat, secondPassword, secondRepeat];
// Tabs and line ends cannot be in a valid answer; the service refuses them, so none is sent.
const field = text => text.replace(/[\t\r\n]/g, ' ');
function request() {
    const wanted = second.value() === 'yes';
    return ['SETUP', field(password.get_text()), field(repeat.get_text()), ai.value(), agents.value(),
        second.value(), wanted ? field(name.get_text()) : '', wanted ? field(secondPassword.get_text()) : '',
        wanted ? field(secondRepeat.get_text()) : ''].join('\t') + '\n';
}
let channel = null, seen = 0, ready = false, finished = false;
function end(text) {
    finished = true;
    for (const widget of [password, repeat, name, secondPassword, secondRepeat, ai.yes, ai.no, agents.yes,
        agents.no, second.yes, second.no, finish]) widget.set_sensitive(false);
    for (const entry of secrets) entry.set_text('');
    status.set_label(text);
}
function replied(reply) {
    if (reply === READY) {
        ready = true;
        status.set_label('');
        finish.set_sensitive(true);
    } else if (!ready) {
        end('The setup service stopped answering. Use the serial console, or restart the machine.');
    } else if (reply === 'DONE') end('Your answers are accepted. Setup completes when this screen closes; then log in as wayuser.');
    else if (reply === 'ELSEWHERE') end('Setup was completed on the serial console. The login screen comes next.');
    else if (reply === 'FAILED') end('Setup failed and nothing was recorded. Restart the machine to set it up again.');
    else if (reply === 'REFUSED limit') end(REFUSED.limit);
    else if (reply === 'REFUSED oversize') end(REFUSED.oversize);
    else if (reply.startsWith('REFUSED ') && REFUSED[reply.slice(8)]) {
        status.set_label(REFUSED[reply.slice(8)]);
        finish.set_sensitive(true);
    } else {
        end('The setup service stopped answering. Use the serial console, or restart the machine.');
    }
}
// The newest reply, once: a file "<number> <reply>\n" whose number grows by one each time.
function poll() {
    if (finished) return GLib.SOURCE_REMOVE;
    let text = null;
    try {
        const [ok, bytes] = GLib.file_get_contents(REPLY);
        if (ok) text = new TextDecoder().decode(bytes);
    } catch (_error) { return GLib.SOURCE_CONTINUE; }
    const match = text === null ? null : /^([0-9]+) ([^\n]*)\n$/.exec(text);
    if (match && Number(match[1]) > seen) {
        seen = Number(match[1]);
        replied(match[2]);
    }
    return GLib.SOURCE_CONTINUE;
}
try {
    if (channelFd >= 0) channel = new OutputStream({fd: channelFd, close_fd: true});
} catch (_error) {
    channel = null;
}
finish.connect('clicked', () => {
    if (ai.value() === null || agents.value() === null || second.value() === null) {
        status.set_label(REFUSED.choices);
        return;
    }
    finish.set_sensitive(false);
    status.set_label('Saving…');
    try {
        if (channel === null) throw new Error('no channel');
        channel.write_all(new TextEncoder().encode(request()), null);
        channel.flush(null);
    } catch (_error) {
        end('The setup service stopped answering. Use the serial console, or restart the machine.');
        return;
    }
    for (const entry of secrets) entry.set_text('');
});
win.present();
password.grab_focus();
GLib.timeout_add(GLib.PRIORITY_DEFAULT, 100, poll);
new GLib.MainLoop(null, false).run();
