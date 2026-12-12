// SPDX-License-Identifier: GPL-3.0-or-later
// Ask Bar presentation; approval cards belong to the trusted prompt session.
import Gio from 'gi://Gio';
import Clutter from 'gi://Clutter';
import Meta from 'gi://Meta';
import Shell from 'gi://Shell';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

export default class WayDesktop extends Extension {
    enable() {
        this._settings = this.getSettings();
        // NORMAL and OVERVIEW, as the Shell's own toggle-application-view on 48 and 50: a session
        // may start in the Overview (upstream's default, Debian's 48; Ubuntu's 50 does not), and
        // a binding outside the current action mode is filtered before it fires.
        Main.wm.addKeybinding('toggle-ask', this._settings, Meta.KeyBindingFlags.IGNORE_AUTOREPEAT,
            Shell.ActionMode.NORMAL | Shell.ActionMode.OVERVIEW,
            () => this._bar ? this._closeAsk() : this._openAsk());
        this._capture = global.stage.connect('captured-event', (_a, event) => {
            if (this._bar && event.type() === Clutter.EventType.KEY_PRESS &&
                event.get_key_symbol() === Clutter.KEY_Return &&
                (event.get_state() & Clutter.ModifierType.CONTROL_MASK)) {
                this._openTerminal();
                return Clutter.EVENT_STOP;
            }
            if (this._bar && event.type() === Clutter.EventType.KEY_PRESS &&
                event.get_key_symbol() === Clutter.KEY_Escape) {
                this._closeAsk();
                return Clutter.EVENT_STOP;
            }
            return Clutter.EVENT_PROPAGATE;
        });
    }

    _openAsk() {
        const monitor = Main.layoutManager.primaryMonitor;
        if (!monitor) return;
        this._bar = new St.BoxLayout({vertical: true, style_class: 'way-ask', reactive: true,
            width: Math.min(1080, monitor.width - 80), height: 350});
        const heading = new St.BoxLayout({style_class: 'way-heading'});
        heading.add_child(new St.Icon({icon_name: 'waylinux-logo', icon_size: 28,
            y_align: Clutter.ActorAlign.CENTER}));
        heading.add_child(new St.Label({text: 'Ask Way', style_class: 'way-title',
            y_align: Clutter.ActorAlign.CENTER}));
        this._bar.add_child(heading);
        this._bar.add_child(new St.Label({text: 'Enter asks your provider · Ctrl+Enter opens Terminal · Esc closes', style_class: 'way-hint'}));
        this._entry = new St.Entry({hint_text: 'Ask a question or describe a task…', can_focus: true});
        this._entry.clutter_text.set_max_length(3072);
        this._entry.clutter_text.connect('activate', () => this._ask());
        this._bar.add_child(this._entry);
        const terminal = new St.Button({label: 'Work on this in Terminal', can_focus: true,
            style_class: 'button', x_align: Clutter.ActorAlign.START});
        terminal.connect('clicked', () => this._openTerminal());
        this._bar.add_child(terminal);
        this._rows = new St.BoxLayout({vertical: true});
        const scroll = new St.ScrollView({x_expand: true, y_expand: true});
        scroll.set_child(this._rows);
        this._bar.add_child(scroll);
        Main.layoutManager.addChrome(this._bar);
        this._bar.set_position(monitor.x + (monitor.width - this._bar.width) / 2,
            monitor.y + monitor.height - this._bar.height - 18);
        global.stage.set_key_focus(this._entry.clutter_text);
    }

    _row(text) {
        if (!this._rows) return;
        let style = 'way-hint';
        if (text.startsWith('[AI MOCK]')) style = 'way-mock';
        else if (text.startsWith('[AI MODEL/UNVALIDATED]')) style = 'way-model';
        else if (text.startsWith('[AI ERROR]')) style = 'way-error';
        // One label per CLI physical line. Never markup, ellipsizing or wrapping
        // that could create an unlabelled model line.
        const row = new St.Label({text, style_class: `way-row ${style}`});
        row.clutter_text.set_ellipsize(0);
        this._rows.add_child(row);
    }

    _ask() {
        if (this._askProcess) return;
        const question = this._entry.get_text().trim();
        if (!question) return;
        this._rows.destroy_all_children();
        this._row('[AI NOTICE] Waiting for an answer…');
        this._entry.clutter_text.set_editable(false);
        const launcher = new Gio.SubprocessLauncher({flags: Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE});
        launcher.setenv('WAY_RUNTIME_DIR', '/run/way-ask', true);
        try {
            // argv, never a shell command. The installed wrapper drops Way rights.
            const child = launcher.spawnv(['/usr/lib/way-desktop/ask', '--', question]);
            this._askProcess = child;
            child.communicate_utf8_async(null, null, (proc, res) => {
                try {
                    const [, stdout] = proc.communicate_utf8_finish(res);
                    if (this._askProcess !== proc || !this._bar) return;
                    this._rows.destroy_all_children();
                    const lines = stdout.trimEnd().split('\n').filter(line => line.startsWith('[AI '));
                    if (!lines.length) this._row('[AI ERROR] Answer service unavailable');
                    for (const line of lines) this._row(line);
                } catch (_e) {
                    if (this._bar) this._row('[AI ERROR] Answer service unavailable');
                } finally {
                    if (this._askProcess === proc) {
                        this._askProcess = null;
                        this._entry?.clutter_text.set_editable(true);
                    }
                }
            });
        } catch (_e) {
            this._askProcess = null;
            this._entry.clutter_text.set_editable(true);
            this._row('[AI ERROR] Answer bridge unavailable');
        }
    }

    _openTerminal() {
        const goal = this._entry.get_text().trim();
        try {
            Gio.Subprocess.new(['/usr/bin/gnome-terminal', '--', '/usr/local/bin/ai',
                '--assist', ...(goal ? [goal] : [])], Gio.SubprocessFlags.NONE);
            this._closeAsk();
        } catch (_error) {
            this._row('[AI ERROR] Open a terminal and run ai --assist.');
        }
    }

    _closeAsk() {
        if (this._askProcess) this._askProcess.force_exit();
        this._askProcess = null;
        if (this._bar) {
            Main.layoutManager.removeChrome(this._bar);
            this._bar.destroy();
        }
        this._bar = this._entry = this._rows = null;
    }

    disable() {
        Main.wm.removeKeybinding('toggle-ask');
        global.stage.disconnect(this._capture);
        this._closeAsk();
        this._settings = null;
    }
}
