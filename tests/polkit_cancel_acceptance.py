"""Check the real helper's D-Bus cancellation protocol against a private test authority."""
import os
from pathlib import Path
import subprocess
import sys

from gi.repository import Gio, GLib
from koios_sentinel.polkit_prompt import BUS, INTERFACE, PATH

if len(sys.argv) == 1:
    sys.exit(subprocess.run(['dbus-run-session', '--', sys.executable, __file__, '--private'],
             timeout=15, env={**os.environ, 'ORIGINAL_ADDRESS': os.environ.get('DBUS_SESSION_BUS_ADDRESS','')}).returncode)
address = os.environ['DBUS_SESSION_BUS_ADDRESS']
assert address and address != os.environ['ORIGINAL_ADDRESS']
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
reply = bus.call_sync('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus',
    'RequestName', GLib.Variant('(su)', (BUS,4)), GLib.VariantType.new('(u)'), Gio.DBusCallFlags.NONE, 2000, None)
assert reply.unpack()[0] == 1
xml = f"""<node><interface name="{INTERFACE}">
<method name="CheckAuthorization"><arg type="(sa{{sv}})" direction="in"/><arg type="s" direction="in"/>
<arg type="a{{ss}}" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/>
<arg type="(bba{{ss}})" direction="out"/></method>
<method name="CancelCheckAuthorization"><arg type="s" direction="in"/></method></interface></node>"""
tokens = []
pending = {}
loop = GLib.MainLoop()

def handle(conn, sender, path, interface, method, params, invocation):
    if method == 'CheckAuthorization':
        subject, action, details, flags, token = params.unpack()
        assert subject[0] == 'unix-process' and subject[1]['pid'] == os.getpid()
        assert action == expected and flags == 1 and not details
        assert token and token not in tokens
        pending[sender, token] = invocation
        if mode == 'stop':
            child.stdin.close()
        elif mode == 'deny':
            pending.pop((sender, token)).return_value(GLib.Variant('((bba{ss}))', ((False, False, {}),)))
            loop.quit()
    else:
        token, = params.unpack()
        pending.pop((sender, token)).return_dbus_error(BUS+'.Error.Cancelled', 'Test cancelled')
        tokens.append(token)
        invocation.return_value(None)
        loop.quit()

bus.register_object(PATH, Gio.DBusNodeInfo.new_for_xml(xml).interfaces[0], handle, None, None)
start = Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]
helper = Path(__file__).resolve().parents[1] / 'src/koios_sentinel/polkit_prompt.py'
for expected in ('org.koios.sentinel.check-apt', 'org.koios.sentinel.check-definitions'):
    for mode in ('stop', 'timeout', 'deny'):
        with subprocess.Popen(['/usr/bin/python3','-I',str(helper),f'{os.getpid()},{start},{os.getuid()}',
                               '0.4' if mode == 'timeout' else '5', expected], stdin=subprocess.PIPE,
                              env={'DBUS_SYSTEM_BUS_ADDRESS':address,'LC_ALL':'C'}) as child:
            loop.run()
            assert child.wait(timeout=3) == (1 if mode == 'deny' else 3)
assert not pending and len(set(tokens)) == 4
print('Private authority confirmed distinct cancellations on pipe closure and timeout, plus denial.')
