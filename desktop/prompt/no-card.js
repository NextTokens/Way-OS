// SPDX-License-Identifier: GPL-3.0-or-later
import Gtk from 'gi://Gtk?version=4.0';
import Gdk from 'gi://Gdk?version=4.0';
import GLib from 'gi://GLib';
Gtk.init();
const [ok, bytes] = GLib.file_get_contents('/etc/way-prompt/indicator');
if (!ok) throw new Error('trusted phrase is unavailable');
const phrase = new TextDecoder().decode(bytes).trim();
const css = new Gtk.CssProvider();
css.load_from_string('window { background: #152638; color: #ffffff; } label { font-size: 30px; }');
Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
const win = new Gtk.Window({title: 'Way secure attention', decorated: false});
const box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 30, margin_start: 190, margin_end: 190, valign: Gtk.Align.CENTER});
win.set_child(box);
box.append(new Gtk.Label({label: 'WAY · TRUSTED ATTENTION SCREEN'}));
box.append(new Gtk.Label({label: `Your private phrase: ${phrase}`, wrap: true}));
box.append(new Gtk.Label({label: 'No consent card is pending. Your desktop will return shortly.', wrap: true}));
win.present();
new GLib.MainLoop(null, false).run();
