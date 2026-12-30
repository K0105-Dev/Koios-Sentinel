"""GTK 3 helper launched with the desktop's system Python and private pipes."""
import json
import sys

import gi
gi.require_version('Gtk', '3.0')
from gi.repository import GLib, Gtk


def emit(action):
    print(action, flush=True)


def build_menu(state, send=emit):
    menu = Gtk.Menu()
    def item(label, action=None):
        entry = Gtk.MenuItem.new_with_label(label)
        if action:
            entry.connect('activate', lambda _: send(action))
        else:
            entry.set_sensitive(False)
        menu.append(entry)

    item('Koios Sentinel · Observation')
    item('Open dashboard', 'open')
    item('Active alerts: ' + str(state['alerts']))
    menu.append(Gtk.SeparatorMenuItem())
    if state['maintenance']:
        item('End maintenance mode', 'maintenance_off')
    else:
        item('Start maintenance mode', 'maintenance_on')
    if state['stopped']:
        item('Resume observation', 'resume')
    else:
        item('Emergency stop', 'stop')
    menu.show_all()
    return menu


def main():
    icon = Gtk.StatusIcon.new_from_icon_name('security-high')
    icon.set_title('Koios Sentinel')
    icon.set_tooltip_text('Koios Sentinel · Open dashboard')
    icon.connect('activate', lambda _: emit('open'))
    icon.connect('notify::embedded', lambda current, _: emit('embedded') if current.is_embedded() else None)
    menu = None
    def popup(_, button, stamp):
        nonlocal menu
        emit('status')
        response = sys.stdin.readline()
        if not response:
            Gtk.main_quit()
            return
        menu = build_menu(json.loads(response))
        menu.popup(None, None, Gtk.StatusIcon.position_menu, icon, button, stamp)

    def closed(*_):
        Gtk.main_quit()
        return False
    GLib.io_add_watch(sys.stdin, GLib.IO_HUP | GLib.IO_ERR, closed)
    icon.connect('popup-menu', popup)
    icon.set_visible(True)
    if icon.is_embedded():
        emit('embedded')
    Gtk.main()


if __name__ == '__main__':
    main()
