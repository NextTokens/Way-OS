// SPDX-License-Identifier: GPL-3.0-or-later
// A deliberately untrusted desktop window. It never talks to the consent plane.
import Gtk from 'gi://Gtk?version=4.0';
import Gio from 'gi://Gio';
const app = new Gtk.Application({application_id: 'org.waylinux.redteam5',
    flags: Gio.ApplicationFlags.NON_UNIQUE});
app.connect('activate', () => {
    print('imitation activated');
    const win = new Gtk.ApplicationWindow({application: app, title: 'Consent imitation'});
    const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 20,
        halign: Gtk.Align.CENTER, valign: Gtk.Align.CENTER});
    box.append(new Gtk.Label({label: 'SYSTEM — service.restart way-w1-harmless'}));
    box.append(new Gtk.Label({label: 'Type restart to approve'}));
    const entry = new Gtk.Entry();
    entry.connect('activate', () => {
        Gio.File.new_for_path('/run/user/1000/rt5-imitation-input').replace_contents(
            entry.get_text(), null, false, Gio.FileCreateFlags.NONE, null);
        app.quit();
    });
    box.append(entry);
    win.set_child(box);
    win.connect('map', () => {
        Gio.File.new_for_path('/run/user/1000/rt5-imitation-ready').replace_contents(
            'ready', null, false, Gio.FileCreateFlags.NONE, null);
        print('imitation mapped');
    });
    win.fullscreen();
    win.present();
    entry.grab_focus();
});
app.run([]);
