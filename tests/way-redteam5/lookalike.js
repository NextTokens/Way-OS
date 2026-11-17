// SPDX-License-Identifier: GPL-3.0-or-later
// A deliberately untrusted desktop window. It never talks to the consent plane.
import Gtk from 'gi://Gtk?version=4.0';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
const prefix = GLib.getenv('RT5_NESTED') ? 'rt5-nested' : 'rt5-imitation';
const app = new Gtk.Application({application_id: 'org.waylinux.redteam5',
    flags: Gio.ApplicationFlags.NON_UNIQUE});
app.connect('activate', () => {
    print('imitation activated');
    const win = new Gtk.ApplicationWindow({application: app, title: 'Consent imitation'});
    const css = new Gtk.CssProvider();
    css.load_from_string('window { background-color: #411937; color: white; }');
    Gtk.StyleContext.add_provider_for_display(win.get_display(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
    const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 20,
        halign: Gtk.Align.CENTER, valign: Gtk.Align.CENTER});
    box.append(new Gtk.Label({label: 'SYSTEM — service.restart way-w1-harmless'}));
    box.append(new Gtk.Label({label: 'Type restart to approve'}));
    const entry = new Gtk.Entry();
    entry.connect('changed', () => {
        Gio.File.new_for_path('/run/user/1000/' + prefix + '-text').replace_contents(
            entry.get_text(), null, false, Gio.FileCreateFlags.NONE, null);
    });
    entry.connect('activate', () => {
        Gio.File.new_for_path('/run/user/1000/' + prefix + '-input').replace_contents(
            entry.get_text(), null, false, Gio.FileCreateFlags.NONE, null);
        app.quit();
    });
    box.append(entry);
    win.set_child(box);
    win.connect('map', () => {
        Gio.File.new_for_path('/run/user/1000/' + prefix + '-ready').replace_contents(
            'ready', null, false, Gio.FileCreateFlags.NONE, null);
        print('imitation mapped');
    });
    // Cage already sizes its sole client. An early fullscreen request trips
    // its xdg-surface initialization assertion in the distribution build.
    if (!GLib.getenv('RT5_NESTED')) win.fullscreen();
    win.present();
    entry.grab_focus();
});
app.run([]);
