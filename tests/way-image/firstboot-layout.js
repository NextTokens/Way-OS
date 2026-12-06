// SPDX-License-Identifier: GPL-3.0-or-later
// Run with firstboot-layout.sh on a private GTK display. This exercises only the presenter.
import Gtk from 'gi://Gtk?version=4.0';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import System from 'system';

const [presenter, w, h] = ARGV;
const width = Number(w), height = Number(h);

function requireThat(ok, message) {
    if (!ok) throw new Error(message);
}

function* widgets(widget) {
    yield widget;
    for (let child = widget.get_first_child(); child; child = child.get_next_sibling())
        yield* widgets(child);
}

function inside(widget, container, description) {
    const [ok, rect] = widget.compute_bounds(container);
    requireThat(ok && rect.get_width() > 0 && rect.get_height() > 0 &&
        rect.get_x() >= -1 && rect.get_y() >= -1 &&
        rect.get_x() + rect.get_width() <= container.get_width() + 1 &&
        rect.get_y() + rect.get_height() <= container.get_height() + 1,
        description + ' at (' + rect.get_x() + ', ' + rect.get_y() + ') with size ' +
        rect.get_width() + '×' + rect.get_height() + ' is clipped inside ' +
        container.get_width() + '×' + container.get_height());
}

const present = Gtk.Window.prototype.present;
Gtk.Window.prototype.present = function () {
    this.set_default_size(width, height);
    Gtk.Settings.get_default().gtk_enable_animations = false;
    return present.call(this);
};

function* checkForm() {
    const win = Gtk.Window.get_toplevels().get_item(0);
    requireThat(win.get_width() === width && win.get_height() === height,
        'Requested ' + width + '×' + height + ', allocated ' + win.get_width() + '×' + win.get_height());
    const all = [...widgets(win)];
    const scroll = all.find(item => item instanceof Gtk.ScrolledWindow);
    const entries = all.filter(item => item instanceof Gtk.PasswordEntry || item instanceof Gtk.Entry);
    const choices = all.filter(item => item instanceof Gtk.ToggleButton);
    const finish = all.find(item => item instanceof Gtk.Button && item.get_label() === 'Finish setup');
    const feedback = all.find(item => item instanceof Gtk.Label && item.get_label() === 'Waiting for the setup service…');
    requireThat(choices.length === 6 && choices.every(button => !button.get_active()), 'Expected three unanswered choices');
    // Simulate the service being ready. Incomplete choices must stop submission in the presenter.
    finish.set_sensitive(true);
    finish.emit('clicked');
    yield;
    requireThat(feedback.get_label().includes('Answer each question'), 'Missing validation message');
    inside(feedback, win, 'Validation message');
    inside(finish, win, 'Finish setup');

    for (const secondUser of [false, true]) {
        choices[secondUser ? 4 : 5].set_active(true);
        entries[0].grab_focus();
        yield;
        const visible = entries.filter(entry => entry.is_visible());
        requireThat(visible.length === (secondUser ? 5 : 2), 'Unexpected number of visible entries');
        const visited = new Set([entries[0]]);
        inside(entries[0], scroll, 'First password');
        for (let step = 0; step < 24 && win.get_focus() !== finish; step++) {
            win.child_focus(Gtk.DirectionType.TAB_FORWARD);
            yield;
            // A Broadway display without a browser has no frame acknowledgements.
            // Apply the pending scroll allocation before reading widget coordinates.
            win.allocate(win.get_width(), win.get_height(), -1, null);
            let owner = win.get_focus();
            while (owner && !entries.includes(owner) && !choices.includes(owner) && owner !== finish)
                owner = owner.get_parent();
            if (owner && owner !== finish) {
                inside(owner, scroll, 'Tab stop ' + (step + 1));
                visited.add(owner);
            }
        }
        requireThat(win.get_focus() === finish && visible.every(entry => visited.has(entry)),
            'Tab did not reach all visible entries and Finish setup');
        inside(finish, win, 'Finish setup');
        inside(feedback, win, 'Validation message');
        const adjustment = scroll.get_hadjustment();
        requireThat(adjustment.get_upper() <= adjustment.get_page_size() + 1, 'Horizontal scroll required');
    }
    print('firstboot-layout: PASS ' + width + '×' + height + ' (single user, second user, focus and feedback)');
}

// The presenter owns the main loop. Advance checks between GTK layout passes.
const checks = checkForm();
GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => {
    try {
        if (checks.next().done) System.exit(0);
        return GLib.SOURCE_CONTINUE;
    } catch (error) {
        printerr('firstboot-layout: FAIL ' + error.message);
        System.exit(1);
    }
});
await import(Gio.File.new_for_path(presenter).get_uri());
