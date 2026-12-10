// SPDX-License-Identifier: GPL-3.0-or-later
// Run with card-layout.sh. All card data and decisions stay inside this process.
import Gtk from 'gi://Gtk?version=4.0';
import GLib from 'gi://GLib';
import Gdk from 'gi://Gdk?version=4.0';
import Gsk from 'gi://Gsk?version=4.0';
import Gio from 'gi://Gio';
import System from 'system';

const [source, w, h, mode] = ARGV;
const width = Number(w), height = Number(h);
const bytes = new TextEncoder();
const hex = text => [...bytes.encode(text)].map(b => b.toString(16).padStart(2, '0')).join('');
const phrase = mode === 'long' ? 'w'.repeat(40) : 'sample blue reed';
const account = 'Acts for user: ' + (mode === 'long' ? 'w'.repeat(32) : 'wayuser') + ' (UID 1000)';
const detailText = 'Risk: privileged\nVerb: service.restart\nArgs: way-w1-harmless\nReason: ' +
    (mode === 'long' ? 'sample request '.repeat(65) + 'w'.repeat(90) : 'local restart request');
const lines = [
    'CARD 1 2 ' + (mode === 'simple' ? '1' : '2') + ' 0 ' +
        ['restart', detailText, 'Requesting agent: Way principal #1', account].map(hex).join(' '),
    'STATE 1 2 0 ' + hex('Card state: PENDING') + ' ' + hex('Expires in 30 s'),
];
if (mode !== 'waiting') lines.push('ARMED 1 2');
if (mode === 'closed' || mode === 'next')
    lines.push('STATE 1 2 1 ' + hex('Card state: DENIED') + ' ' + hex('Expired'));
if (mode === 'next')
    lines.push(lines[0].replace('CARD 1 2 ', 'CARD 1 3 '), 'ARMED 1 3');
const input = Gio.MemoryInputStream.new_from_bytes(new GLib.Bytes(bytes.encode(lines.join('\n') + '\n')));
const output = Gio.MemoryOutputStream.new_resizable();
Gio.SocketClient.prototype.connect = function (address) {
    if (address.get_path() !== '/run/way-prompt/ui.sock') throw new Error('Unexpected endpoint');
    return Gio.SimpleIOStream.new(input, output);
};
const readFile = GLib.file_get_contents, fileTest = GLib.file_test;
GLib.file_get_contents = path => path === '/run/way-prompt/indicator' ?
    [true, bytes.encode(phrase)] : readFile(path);
let closing = false;
GLib.file_test = (path, flags) => path === '/run/way-prompt/handback-notice' ? closing : fileTest(path, flags);
const present = Gtk.Window.prototype.present;
Gtk.Window.prototype.present = function () {
    // The browserless Broadway monitor is 1024×768. Permit an exact reference
    // allocation above that size; at small sizes test the window's true minimum.
    if (width > 1024 || height > 768) this.set_size_request(width, height);
    this.set_default_size(width, height);
    Gtk.Settings.get_default().gtk_enable_animations = false;
    if (mode === 'normal' || mode === 'long')
        [...widgets(this)].find(widget => widget instanceof Gtk.Entry).set_text('restart');
    return present.call(this);
};

function* widgets(widget) {
    yield widget;
    for (let child = widget.get_first_child(); child; child = child.get_next_sibling())
        yield* widgets(child);
}
function check(condition, reason) {
    if (!condition) throw new Error(reason);
}
function rect(widget, parent) {
    const [ok, bounds] = widget.compute_bounds(parent);
    check(ok, 'Widget has no layout bounds');
    return {x: bounds.get_x(), y: bounds.get_y(), w: bounds.get_width(), h: bounds.get_height()};
}
function inside(widget, container, name) {
    const r = rect(widget, container);
    check(r.w > 0 && r.h > 0 && r.x >= -1 && r.y >= -1 &&
        r.x + r.w <= container.get_width() + 1 && r.y + r.h <= container.get_height() + 1,
        name + ' outside ' + container.get_width() + '×' + container.get_height() + ': ' + JSON.stringify(r));
}
function allocated(win) {
    // Broadway has no browser here to acknowledge the next frame.
    win.allocate(win.get_width(), win.get_height(), -1, null);
}
function readWhole(widget, scroll, win, name) {
    const adjustment = scroll.get_vadjustment();
    for (const top of [true, false]) {
        const r = rect(widget, scroll);
        adjustment.set_value(adjustment.get_value() + r.y + (top ? 0 : r.h - scroll.get_height()));
        allocated(win);
        const now = rect(widget, scroll);
        const edge = top ? now.y : now.y + now.h;
        check(now.w > 0 && now.h > 0 && now.x >= -1 && now.x + now.w <= scroll.get_width() + 1 &&
            edge >= -1 && edge <= scroll.get_height() + 1, name + ' cannot be read: ' + JSON.stringify(now));
    }
}
// Read two rendered colors inside the actual button, including glyph interiors.
function checkApprovalColors(win, button) {
    const snapshot = new Gtk.Snapshot();
    Gtk.WidgetPaintable.new(win).snapshot(snapshot, win.get_width(), win.get_height());
    const renderer = Gsk.CairoRenderer.new();
    renderer.realize(win.get_surface());
    const texture = renderer.render_texture(snapshot.to_node(), null);
    renderer.unrealize();
    const pixbuf = Gdk.pixbuf_get_from_texture(texture);
    const pixels = pixbuf.get_pixels();
    const area = rect(button, win);
    const counts = new Map();
    for (let y = Math.ceil(area.y + 8); y < area.y + area.h - 8; y++) {
        for (let x = Math.ceil(area.x + 8); x < area.x + area.w - 8; x++) {
            const i = y * pixbuf.get_rowstride() + x * pixbuf.get_n_channels();
            const rgb = (pixels[i] << 16) | (pixels[i + 1] << 8) | pixels[i + 2];
            counts.set(rgb, (counts.get(rgb) ?? 0) + 1);
        }
    }
    const [foreground, background] = button.get_sensitive() ? [0xffffff, 0x236b49] : [0xd0d4d7, 0x444b50];
    check(counts.get(foreground) > 20 && counts.get(background) > 1000,
        'Expected readable approval glyphs and a distinct ' + (button.get_sensitive() ? 'armed' : 'disabled') +
        ' button fill; dominant colors ' + [...counts].sort((a,b) => b[1]-a[1]).slice(0,4)
            .map(([rgb,n]) => rgb.toString(16) + '=' + n).join(', '));
}
function* exercise() {
    const win = Gtk.Window.get_toplevels().get_item(0);
    const all = [...widgets(win)];
    const label = text => all.find(x => x instanceof Gtk.Label && x.get_label().includes(text));
    const button = text => all.find(x => x instanceof Gtk.Button && x.get_label() === text);
    const approve = all.find(x => x instanceof Gtk.Button && x.has_css_class('approval'));
    const deny = button('DENY');
    const entry = all.find(x => x instanceof Gtk.Entry);
    check(approve && deny && entry, 'The card controls did not appear');
    const expectApproval = (text, ready) => {
        check(approve.get_label() === text && approve.has_css_class('armed') === ready,
            'Unexpected approval state: ' + approve.get_label());
    };
    if (mode === 'waiting') {
        entry.set_text('restart');
        expectApproval('APPROVE - waiting', false);
        print('card-layout: PASS complete word before timer');
        return;
    }
    if (mode === 'closed') {
        expectApproval('Request closed', false);
    } else if (mode === 'editing' || mode === 'next') {
        expectApproval('Type to approve', false);
        check(approve.get_sensitive() && deny.get_sensitive() && entry.get_sensitive(), 'Fresh card controls inactive');
        inside(approve, win, 'confirmation required button');
        entry.set_text('restar');
        expectApproval('Type to approve', false);
        entry.set_text('restart');
        expectApproval('APPROVE - ARMED', true);
        entry.set_text('');
        expectApproval('Type to approve', false);
        entry.set_text('restart');
        expectApproval('APPROVE - ARMED', true);
        print('card-layout: PASS confirmation edits after timer');
        return;
    } else {
        expectApproval('APPROVE - ARMED', true);
    }
    const target = rect(approve, win), refusal = rect(deny, win);
    print('card-layout: ' + width + '×' + height + ' allocated ' + win.get_width() + '×' +
        win.get_height() + '; DENY ' + JSON.stringify(refusal) + '; APPROVE ' + JSON.stringify(target));
    check(win.get_width() === width && win.get_height() === height, 'Window exceeds requested size');
    if (width === 640 && (mode === 'normal' || mode === 'closed')) checkApprovalColors(win, approve);
    const scroll = all.find(x => x instanceof Gtk.ScrolledWindow);
    const indicator = label('Your private phrase: ' + phrase);
    const hint = label(mode === 'simple' ? 'Click APPROVE to consent.' : 'then click APPROVE.');
    const instruction = label('Enter and Escape always deny.');
    for (const [widget, name] of [[indicator,'private phrase'], [hint,'noun instruction'],
        [approve,'APPROVE'], [deny,'DENY'], [instruction,'keyboard denial']])
        inside(widget, win, name);
    check(entry.get_visible() === (mode !== 'simple'), 'Unexpected noun entry visibility');
    if (entry.get_visible()) inside(entry,win,'noun entry');
    check(!approve.get_focusable() && refusal.x + refusal.w < target.x &&
        Math.abs(refusal.y - target.y) <= 1, 'Approval or denial target changed');
    check(rect(indicator, win).y + rect(indicator, win).h <= rect(scroll, win).y + 1 &&
        rect(scroll, win).y + rect(scroll, win).h <= rect(hint, win).y + 1 &&
        (!entry.get_visible() || rect(entry, win).y + rect(entry, win).h < target.y) &&
        target.y + target.h <= rect(instruction, win).y + 1, 'Card sections overlap');
    if (mode === 'normal') {
        inside(label('Requesting agent:'), scroll, 'initial request identity');
        inside(label(detailText), scroll, 'initial request details');
    }
    if (width === 1280 && height === 800 && mode === 'normal') {
        const position = widget => rect(widget, win).y;
        check(position(label('Requesting agent:')) >= 170 && position(label('Card state:')) <= 305 &&
            position(label('REQUEST DETAILS')) >= 200 && position(label('REQUEST DETAILS')) <= 419 &&
            position(label(detailText)) >= 250 && position(entry) >= 420 && position(entry) < 521 &&
            position(label('On a supported keyboard')) >= 670,
            'Reference identity, request, noun or advice moved outside the image walk’s bands');
    }
    const guidance = label('On a supported keyboard');
    for (const [widget, name] of [[label('Requesting agent:'),'identity'], [label('Card state:'),'card state'],
        [label(mode === 'closed' ? 'Expired' : 'Expires in'),'deadline'], [label('REQUEST DETAILS'),'request frame title'], [label(detailText),'request details'],
        [guidance,'trusted-screen advice']]) {
        if (widget.is_ancestor(scroll)) readWhole(widget, scroll, win, name);
        else inside(widget, win, name);
    }
    const horizontal = scroll.get_hadjustment();
    check(horizontal.get_upper() <= horizontal.get_page_size() + 1, 'Horizontal scroll required');
    if (mode === 'long') check(label(detailText).get_layout().get_line_count() > 3, 'Long request did not wrap');
    if (width === 1280 && height === 800) {
        check(Math.abs(target.x-652) <= 1 && Math.abs(target.y-521) <= 1 &&
              Math.abs(refusal.x-240) <= 1 && Math.abs(refusal.y-521) <= 1, 'Reference pointer targets moved');
    }
    if (mode === 'closed') {
        check(!approve.get_sensitive() && !deny.get_sensitive() && !entry.get_sensitive(), 'Final controls still active');
    } else {
        if (entry.get_visible()) {
            check(entry === win.get_focus() || win.get_focus()?.is_ancestor(entry), 'Noun entry lost focus');
            win.child_focus(Gtk.DirectionType.TAB_FORWARD);
            check(win.get_focus() === deny, 'Tab from the noun did not reach DENY');
        }
        const controllers = win.observe_controllers();
        for (let i = 0; i < controllers.get_n_items(); i++) {
            const controller = controllers.get_item(i);
            if (controller instanceof Gtk.EventControllerKey && controller.get_propagation_phase() === Gtk.PropagationPhase.CAPTURE) {
                controller.emit('key-pressed', Gdk.KEY_Return, 0, 0);
                controller.emit('key-pressed', Gdk.KEY_Escape, 0, 0);
            }
        }
        if (entry.get_visible()) entry.set_text('restart');
        approve.emit('clicked');
        output.close(null);
        const events = new TextDecoder().decode(output.steal_as_bytes().toArray());
        check(events.endsWith('DENY 1 2\nDENY 1 2\nAPPROVE 1 2 ' + (entry.get_visible() ? hex('restart') : '-') + '\n'),
            'Expected keyboard denials followed by the synthetic button click');
    }
    closing = true;
    yield;
    allocated(win);
    const closed = [...widgets(win)].filter(x => x instanceof Gtk.Label);
    const notice = closed.find(x => x.get_label().includes('Trusted screen closing.'));
    check(notice, 'Closing notice missing'); inside(notice, win, 'closing notice');
    if (mode === 'closed') {
        const outcome = closed.find(x => x.get_label() === 'Card state: DENIED');
        check(outcome, 'Final state missing'); inside(outcome, win, 'closing outcome');
    }
    print('card-layout: PASS ' + width + '×' + height + ' ' + mode);
}
const steps = exercise();
GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => {
    try {
        if (steps.next().done) System.exit(0);
    } catch (e) {
        printerr('card-layout: FAIL ' + e.message);
        System.exit(1);
    }
    return GLib.SOURCE_CONTINUE;
});
await import(Gio.File.new_for_path(source).get_uri());
