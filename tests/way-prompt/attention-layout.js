// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the shipped GTK screen using synthetic files and an in-memory helper connection.
import Gtk from 'gi://Gtk?version=4.0';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import System from 'system';

const [source, w, h, mode] = ARGV;
const width = Number(w), height = Number(h);
const phrase = mode === 'long' ? 'W'.repeat(40) : '';
const encode = text => new TextEncoder().encode(text);
const password = 'fixture', chosen = 'example phrase';
const prefix = '/run/way-prompt/';
let closing = false, writes = 0, closed = false, read = 0;
const file = GLib.file_get_contents, test = GLib.file_test;
GLib.file_get_contents = path => path === prefix + 'indicator' ? [!!phrase, encode(phrase)] : file(path);
GLib.file_test = (path, flags) => {
    if (!path.startsWith(prefix)) return test(path, flags);
    switch (path.slice(prefix.length)) {
    case 'no-phrase': return !phrase;
    case 'no-active-user': return mode === 'inactive';
    case 'phrase-helper-unavailable': return mode === 'unavailable';
    case 'phrase.sock': return true;
    case 'handback-notice': return closing;
    default: return false;
    }
};
function check(ok, why) {
    if (!ok) throw new Error(why);
}
Gio.SocketClient.prototype.connect = address => {
    check(address.get_path() === prefix + 'phrase.sock', 'unexpected endpoint');
    return {
        get_input_stream: () => ({read_bytes() {
            const reply = read++ === 0 ? 'READY\n' : mode === 'long' ? 'SAVED\n' : 'DENIED\n';
            return new GLib.Bytes(encode(reply));
        }}),
        get_output_stream: () => ({write_all(buf) {
            writes++;
            check(new TextDecoder().decode(buf) === password + '\t' + chosen + '\t' + chosen + '\n', 'unexpected helper frame');
            return true;
        }}),
        close() { closed = true; }
    };
};
const present = Gtk.Window.prototype.present;
Gtk.Window.prototype.present = function () {
    this.set_default_size(width, height);
    if (width > 1024 || height > 768) this.set_size_request(width, height);
    Gtk.Settings.get_default().gtk_enable_animations = false;
    return present.call(this);
};

function* children(widget) {
    if (!widget.is_visible()) return;
    yield widget;
    for (let child = widget.get_first_child(); child; child = child.get_next_sibling())
        yield* children(child);
}
function* exercise() {
    const win = Gtk.Window.get_toplevels().get_item(0);
    const widgets = () => [...children(win)];
    const label = text => widgets().find(v => v instanceof Gtk.Label && v.get_label().startsWith(text));
    const button = text => widgets().find(v => v instanceof Gtk.Button && v.get_label() === text);
    const rect = widget => {
        check(widget, 'expected widget missing');
        const [ok, b] = widget.compute_bounds(win);
        check(ok, 'widget has no window bounds');
        return [b.get_x(), b.get_y(), b.get_x() + b.get_width(), b.get_y() + b.get_height()];
    };
    const visible = widget => {
        const [x,y,right,bottom] = rect(widget);
        check(x >= 0 && y >= 0 && right <= width && bottom <= height && x < right && y < bottom, 'clipped widget');
        if (widget instanceof Gtk.Label) {
            const [textWidth,textHeight] = widget.get_layout().get_pixel_size();
            check(!widget.get_layout().is_ellipsized() && textWidth <= right-x+1 && textHeight <= bottom-y+1, 'clipped text');
        }
    };
    const hit = (widget,x,y) => {
        const [l,t,r,b] = rect(widget);
        check(l <= x && x < r && t <= y && y < b, 'reference coordinate moved');
    };
    const ordered = items => {
        for (let i=1; i<items.length; i++)
            check(rect(items[i-1])[3] <= rect(items[i])[1], 'overlapping rows');
    };
    const layout = () => win.allocate(win.get_width(),win.get_height(),-1,null);
    layout();
    check(win.get_width() === width && win.get_height() === height, 'window exceeds display');
    const indicator = label(phrase ? 'Your private phrase: ' : mode === 'inactive' ? 'No local user' : 'No phrase set.');
    if (phrase) check(indicator.get_label().endsWith(phrase), 'incomplete long phrase');
    const advice = label(phrase ? 'This screen shows' : 'Once you set');
    const trigger = button(phrase ? 'Change private phrase' : 'Set private phrase');
    const idle = [label('WAY ·'),indicator,label('No consent card'),advice];
    if (mode === 'unavailable') idle.push(label('Phrase editor unavailable.'));
    if (trigger) idle.push(trigger);
    idle.forEach(visible); ordered(idle);
    if (mode === 'inactive' || mode === 'unavailable') {
        check(!trigger && read === 0, 'editor available without its prerequisites');
        closing = true; yield; layout();
        visible(label('Trusted screen closing.'));
        check(widgets().filter(v => v instanceof Gtk.Label).length === 1, 'spurious closing outcome');
        print('PASS attention '+width+'x'+height+' '+mode+': idle and handback');
        return;
    }
    if (width===1280) {
        hit(indicator,640,400);
        hit(trigger,640,725);
        check(rect(advice)[1] >= 585 && rect(advice)[3] <= 705,'reference idle advice band moved');
    }
    trigger.emit('clicked'); yield;
    layout();
    const entries = widgets().filter(v => v instanceof Gtk.PasswordEntry);
    check(entries.length === 3, 'expected three masked inputs');
    const save = button('Save private phrase'), cancel = button('Cancel');
    const form = [label(phrase ? 'CHANGE PRIVATE' : 'SET PRIVATE'),label('Enter your own'),...entries,save,cancel];
    form.forEach(visible); ordered([...form,advice]);
    if (width===1280) {
        [318,366,414].forEach((y,i) => { hit(entries[i],138,y-16); hit(entries[i],400,y); });
        hit(save,640,465); hit(cancel,640,525);
        check(rect(advice)[1] >= 690 && rect(advice)[3] <= 795,'reference editor advice band moved');
    }
    save.emit('clicked'); yield;
    layout();
    const validation = label('Check the password and matching');
    visible(validation); ordered([cancel,validation,advice]);
    check(writes===0 && !closed && save.get_sensitive(),'invalid edit submitted');
    const scroll = widgets().find(v => v instanceof Gtk.ScrolledWindow);
    const adj = scroll.get_vadjustment();
    adj.set_value(Math.max(0,adj.get_upper()-adj.get_page_size())); yield;
    layout(); visible(advice);
    adj.set_value(0); yield;
    if (mode==='cancel') cancel.emit('clicked');
    else {
        [password,chosen,chosen].forEach((value,i) => entries[i].set_text(value));
        save.emit('clicked');
        check(entries.every(entry => entry.get_text()===''),'submitted inputs retained');
    }
    yield; layout();
    const outcome = mode==='cancel' ? 'Phrase change canceled.' :
        mode==='long' ? 'Private phrase saved.' : 'Password refused.';
    const result = label(outcome);
    visible(result);
    check(closed && writes===(mode==='cancel' ? 0 : 1),'unexpected helper transaction');
    check(!save.get_sensitive() && !cancel.get_sensitive(),'terminal result is actionable');
    closing=true; yield; layout();
    const notice=label('Trusted screen closing.');
    const finalResult=label(outcome);
    visible(notice); visible(finalResult); ordered([notice,finalResult]);
    check(notice.get_label().includes('Next is your ordinary desktop'),'missing trusted handback direction');
    check(widgets().filter(v => v instanceof Gtk.Label).length===2 &&
          !widgets().some(v => v instanceof Gtk.PasswordEntry || v instanceof Gtk.Button),'editor or private content on handback');
    if (width===1280) {
        hit(notice,640,400);
        hit(finalResult,640,580);
    }
    print('PASS attention '+width+'x'+height+' '+mode+': idle, editor, validation, helper outcome and handback');
}
const steps=exercise();
GLib.timeout_add(GLib.PRIORITY_DEFAULT,150,() => {
    try { if (steps.next().done) System.exit(0); }
    catch (error) { printerr(error.message+'\n'+error.stack); System.exit(1); }
    return GLib.SOURCE_CONTINUE;
});
await import(Gio.File.new_for_path(source).get_uri());
