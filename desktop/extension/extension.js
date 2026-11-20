// SPDX-License-Identifier: GPL-3.0-or-later
// Behaviour from WayOS userland/coreutils/wayask.c, lib/wayask_core.h and
// apps/wayconsent.c at a581659e. GNOME presentation is new; C prompt rules stay
// in the nominated helper. This extension holds no Way presenter descriptor.
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import Shell from 'gi://Shell';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';

const encode = s => Array.from(new TextEncoder().encode(s), b => b.toString(16).padStart(2, '0')).join('') || '-';
const decode = s => s === '-' ? '' : new TextDecoder().decode(Uint8Array.from(s.match(/../g) ?? [], b => parseInt(b, 16)));

export default class WayDesktop extends Extension {
    enable() {
        this._alive = true;
        this._cancel = new Gio.Cancellable();
        this._settings = this.getSettings();
        // NORMAL and OVERVIEW, as the Shell's own toggle-application-view on 48 and 50: a session
        // may start in the Overview (upstream's default, Debian's 48; Ubuntu's 50 does not), and
        // a binding outside the current action mode is filtered before it fires. Never a modal
        // mode: the consent card's grab keeps its SYSTEM_MODAL mode and the bar stays closed.
        Main.wm.addKeybinding('toggle-ask', this._settings, Meta.KeyBindingFlags.IGNORE_AUTOREPEAT,
            Shell.ActionMode.NORMAL | Shell.ActionMode.OVERVIEW,
            () => this._bar ? this._closeAsk() : this._openAsk());
        this._capture = global.stage.connect('captured-event', (_a, event) => {
            if (event.type() !== Clutter.EventType.KEY_PRESS)
                return Clutter.EVENT_PROPAGATE;
            const key = event.get_key_symbol();
            if (this._card && [Clutter.KEY_Return, Clutter.KEY_KP_Enter, Clutter.KEY_Escape].includes(key)) {
                this._answer('DENY');
                return Clutter.EVENT_STOP;
            }
            if (this._bar && key === Clutter.KEY_Escape) {
                this._closeAsk();
                return Clutter.EVENT_STOP;
            }
            return Clutter.EVENT_PROPAGATE;
        });
        this._connect();
    }

    _openAsk() {
        if (this._card) return;
        const monitor = Main.layoutManager.primaryMonitor;
        if (!monitor) return;
        this._bar = new St.BoxLayout({vertical: true, style_class: 'way-ask', reactive: true,
            width: Math.min(1080, monitor.width - 80), height: 350});
        this._bar.add_child(new St.Label({text: 'Ask Way', style_class: 'way-title'}));
        this._bar.add_child(new St.Label({text: 'Answers only · Super+/ opens · Esc closes', style_class: 'way-hint'}));
        this._entry = new St.Entry({hint_text: 'Ask a question…', can_focus: true});
        this._entry.clutter_text.set_max_length(3072);
        this._entry.clutter_text.connect('activate', () => this._ask());
        this._bar.add_child(this._entry);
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

    _closeAsk() {
        if (this._askProcess) this._askProcess.force_exit();
        this._askProcess = null;
        if (this._bar) {
            Main.layoutManager.removeChrome(this._bar);
            this._bar.destroy();
        }
        this._bar = this._entry = this._rows = null;
    }

    _connect() {
        const client = new Gio.SocketClient();
        client.connect_async(new Gio.UnixSocketAddress({path: '/run/way-desktop/presenter.sock'}),
            this._cancel, (c, result) => {
                if (!this._alive) return;
                try {
                    this._connection = c.connect_finish(result);
                    this._input = new Gio.DataInputStream({base_stream: this._connection.get_input_stream()});
                    this._output = this._connection.get_output_stream();
                    this._read();
                } catch (_e) {
                    this._retry = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1000, () => {
                        this._retry = 0;
                        this._connect();
                        return GLib.SOURCE_REMOVE;
                    });
                }
            });
    }

    _read() {
        this._input.read_line_async(GLib.PRIORITY_DEFAULT, this._cancel, (input, result) => {
            if (!this._alive) return;
            try {
                const [line] = input.read_line_finish_utf8(result);
                if (line === null) throw new Error('Presenter disconnected');
                if (line.length > 1024) throw new Error('Oversize presenter frame');
                this._message(line.split(' '));
                this._read();
            } catch (e) {
                console.error(`Way presenter: ${e.message}`);
                this._closeCard();
                this._connection?.close(null);
                this._connection = null;
                this._connect();
            }
        });
    }

    _send(command, extra = '') {
        if (!this._card || !this._output) return;
        const text = `${command} ${this._card.task} ${this._card.corr}${extra}\n`;
        // At most 100 bytes to a private local helper; async to avoid blocking Shell.
        this._output.write_all_async(new TextEncoder().encode(text), GLib.PRIORITY_DEFAULT,
            this._cancel, (out, res) => {
                try { out.write_all_finish(res); } catch (_e) {
                    this._closeCard();
                    this._connection?.close(null); // withdrawal on failed delivery
                }
            });
    }

    _message(p) {
        if (p[0] === 'CARD' && p.length === 7) {
            this._showCard({task: p[1], corr: p[2], tier: Number(p[3]),
                noun: decode(p[5]), text: decode(p[6])});
        } else if (this._card && p[1] === this._card.task && p[2] === this._card.corr) {
            if (p[0] === 'CLOSED') this._closeCard();
            else if (p[0] === 'ARMED') {
                this._approve.add_style_class_name('armed');
                this._status.set_text('Approval armed · Enter always denies');
            } else if (p[0] === 'STATUS') this._status.set_text(decode(p[3]));
        }
    }

    _showCard(card) {
        this._closeAsk();
        this._closeCard();
        this._card = card;
        const dialog = new ModalDialog.ModalDialog({styleClass: 'way-consent',
            shouldFadeIn: false, shouldFadeOut: false, destroyOnClose: true});
        this._dialog = dialog;
        // A modal grab starts event propagation here, below global.stage.
        dialog.connect('captured-event', (_a, event) => {
            if (event.type() === Clutter.EventType.KEY_PRESS &&
                [Clutter.KEY_Return, Clutter.KEY_KP_Enter, Clutter.KEY_Escape].includes(event.get_key_symbol())) {
                this._answer('DENY');
                return Clutter.EVENT_STOP;
            }
            return Clutter.EVENT_PROPAGATE;
        });
        dialog.contentLayout.add_style_class_name('way-consent-content');
        dialog.contentLayout.add_child(new St.Label({text: 'Allow this agent action?', style_class: 'way-title'}));
        for (const line of card.text.split('\n').slice(1)) {
            const label = new St.Label({text: line,
                style_class: line.startsWith('Risk:') ? 'way-risk' : 'way-card-line'});
            label.clutter_text.set_ellipsize(0);
            dialog.contentLayout.add_child(label);
        }
        this._noun = null;
        if (card.tier >= 2) {
            dialog.contentLayout.add_child(new St.Label({text: `Type ${card.noun} to confirm. Then click APPROVE.`, style_class: 'way-hint'}));
            this._noun = new St.Entry({can_focus: true, hint_text: card.noun});
            this._noun.clutter_text.set_max_length(32);
            dialog.contentLayout.add_child(this._noun);
        }
        this._status = new St.Label({text: 'Wait 600 ms · Enter always denies', style_class: 'way-hint'});
        dialog.contentLayout.add_child(this._status);
        const actions = new St.BoxLayout({style_class: 'way-actions', x_align: Clutter.ActorAlign.CENTER});
        const deny = new St.Button({label: 'DENY', can_focus: true, style_class: 'way-deny'});
        deny.connect('clicked', () => this._answer('DENY'));
        this._approve = new St.Button({label: 'APPROVE', can_focus: false, reactive: true, style_class: 'way-approve'});
        // APPROVE is deliberately absent from the keyboard focus chain. Shell
        // reports the explicit button action; the helper enforces delay/noun.
        this._approve.connect('clicked', () => this._answer('APPROVE'));
        actions.add_child(deny);
        actions.add_child(this._approve);
        dialog.contentLayout.add_child(actions);
        dialog.setInitialKeyFocus(this._noun ? this._noun.clutter_text : deny);
        dialog.connect('opened', () => {
            // opened precedes layout when fades are disabled. Acknowledge only
            // after the first actual frame, so early pointer hits reach the card.
            this._paint = global.stage.connect('after-paint', () => {
                global.stage.disconnect(this._paint);
                this._paint = 0;
                this._send('SHOWN');
            });
        });
        if (!dialog.open()) {
            this._answer('DENY');
            this._closeCard();
        }
    }

    _answer(command) {
        this._send(command, command === 'APPROVE' ? ` ${encode(this._noun?.get_text() ?? '')}` : '');
    }
    _closeCard() {
        if (this._paint) {
            global.stage.disconnect(this._paint);
            this._paint = 0;
        }
        this._card = null;
        this._dialog?.close();
        this._dialog = this._noun = this._status = this._approve = null;
    }
    disable() {
        this._alive = false;
        Main.wm.removeKeybinding('toggle-ask');
        global.stage.disconnect(this._capture);
        if (this._retry) GLib.source_remove(this._retry);
        this._cancel.cancel();
        this._closeAsk();
        this._closeCard();
        this._connection?.close(null);
        this._connection = this._input = this._output = this._settings = null;
    }
}
