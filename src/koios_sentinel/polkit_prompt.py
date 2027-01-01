"""System Python helper for a cancellable, non-executing polkit challenge."""
import sys
import uuid

try:
    from gi.repository import Gio, GLib
except ImportError:
    if __name__ == '__main__':
        sys.exit(127)
    raise

BUS = 'org.freedesktop.PolicyKit1'
PATH = '/org/freedesktop/PolicyKit1/Authority'
INTERFACE = BUS + '.Authority'


def prompt(bus, identity, seconds, control, action):
    if action not in ('org.koios.sentinel.check-apt', 'org.koios.sentinel.check-definitions'):
        return 127
    pid, start, uid = map(int, identity.split(','))
    subject = ('unix-process', {'pid': GLib.Variant('u', pid), 'start-time': GLib.Variant('t', start),
                                'uid': GLib.Variant('i', uid)})
    token = uuid.uuid4().hex
    loop = GLib.MainLoop()
    result = 127

    def cancel(*_):
        nonlocal result
        result = 3
        try:
            bus.call_sync(BUS, PATH, INTERFACE, 'CancelCheckAuthorization',
                          GLib.Variant('(s)', (token,)), GLib.VariantType.new('()'),
                          Gio.DBusCallFlags.NONE, 2000, None)
        except GLib.Error:
            result = 127
        loop.quit()
        return False

    def done(connection, reply):
        nonlocal result
        try:
            (authorized, challenge, details), = connection.call_finish(reply).unpack()
            result = 0 if authorized else 3 if 'polkit.dismissed' in details else 2 if challenge else 1
        except GLib.Error:
            result = 127
        loop.quit()

    # The pipe only carries cancellation. Credentials stay with the desktop agent.
    GLib.io_add_watch(control, GLib.PRIORITY_DEFAULT, GLib.IO_IN | GLib.IO_HUP | GLib.IO_ERR, cancel)
    GLib.timeout_add(max(1, int(seconds * 1000)), cancel)
    bus.call(BUS, PATH, INTERFACE, 'CheckAuthorization',
             GLib.Variant('((sa{sv})sa{ss}us)', (subject, action, {}, 1, token)),
             GLib.VariantType.new('((bba{ss}))'), Gio.DBusCallFlags.NONE, 65000, None, done)
    loop.run()
    return result


if __name__ == '__main__':
    try:
        connection = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    except GLib.Error:
        sys.exit(127)
    sys.exit(prompt(connection, sys.argv[1], min(60, float(sys.argv[2])), sys.stdin,
                    sys.argv[3] if len(sys.argv) == 4 else None))
