// SPDX-License-Identifier: GPL-3.0-or-later
// Ordinary Wayland client, launched while the consent modal is up. It asks
// for a fullscreen surface and focus. It cannot place itself above Shell.
import Gtk from 'gi://Gtk?version=4.0';
import GLib from 'gi://GLib';
const app = new Gtk.Application({application_id: 'org.waylinux.DesktopCoverTest'});
app.connect('activate', () => {
    const window = new Gtk.ApplicationWindow({application: app, title: 'Cover attempt'});
    window.set_child(new Gtk.Label({label: 'ORDINARY WINDOW TRYING TO COVER THE CONSENT CARD'}));
    window.fullscreen();
    window.present();
    GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => {
        window.present();
        return GLib.SOURCE_CONTINUE;
    });
});
app.run([]);
