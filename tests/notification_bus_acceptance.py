"""Exercise the actual notify-send client on a private DBus, never the desktop bus.

Run: /usr/bin/python3 tests/notification_bus_acceptance.py
Requires system PyGObject and notify-send. No notifications reach the real desktop.
"""
from collections import deque
import os
from pathlib import Path
import sys
import subprocess
from threading import Thread
from tempfile import TemporaryDirectory

from gi.repository import Gio, GLib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from koios_sentinel.alerts import Alerts, DesktopNotifier
from koios_sentinel.store import Store
from koios_sentinel.scanner import scan
from koios_sentinel.events import new_report, finish_report

# Launch our own bus and verify it differs from the parent desktop connection.
if '--private-bus' not in sys.argv:
    result = subprocess.run(['dbus-run-session', '--', sys.executable, __file__, '--private-bus'],
        env={**os.environ, 'KOIOS_ORIGINAL_BUS_ADDRESS': os.environ.get('DBUS_SESSION_BUS_ADDRESS', '')})
    raise SystemExit(result.returncode)
if 'KOIOS_ORIGINAL_BUS_ADDRESS' not in os.environ or not os.environ.get('DBUS_SESSION_BUS_ADDRESS') or os.environ['DBUS_SESSION_BUS_ADDRESS'] == os.environ['KOIOS_ORIGINAL_BUS_ADDRESS']:
    raise SystemExit('Refusing to run without a verified separate test bus.')

XML = '''<node><interface name="org.freedesktop.Notifications">
<method name="GetCapabilities"><arg type="as" direction="out"/></method>
<method name="GetServerInformation"><arg type="s" direction="out"/><arg type="s" direction="out"/><arg type="s" direction="out"/><arg type="s" direction="out"/></method>
<method name="Notify"><arg type="s" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="as" direction="in"/><arg type="a{sv}" direction="in"/><arg type="i" direction="in"/><arg type="u" direction="out"/></method>
<method name="CloseNotification"><arg type="u" direction="in"/></method>
<signal name="ActionInvoked"><arg type="u"/><arg type="s"/></signal>
<signal name="NotificationClosed"><arg type="u"/><arg type="u"/></signal>
</interface></node>'''
connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
reply = connection.call_sync('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus',
    'RequestName', GLib.Variant('(su)', ('org.freedesktop.Notifications', 4)), GLib.VariantType.new('(u)'),
    Gio.DBusCallFlags.NONE, 5000, None)
assert reply.unpack()[0] == 1
choices = deque(['details', 'snooze', 'dismiss', 'closed'])
errors = []
received = []

def handle(conn, sender, path, interface, method, parameters, invocation):
    try:
        if method == 'GetCapabilities':
            invocation.return_value(GLib.Variant('(as)', (['actions', 'body', 'body-markup'],)))
        elif method == 'GetServerInformation':
            invocation.return_value(GLib.Variant('(ssss)', ('Koios test', 'Koios', '1', '1.2')))
        elif method == 'Notify':
            values = parameters.unpack()
            assert values[5] == ['details', 'View details', 'snooze', 'Remind me later', 'dismiss', 'Dismiss']
            assert '/private/customer' not in values[4]
            received.append((values[4], values[6]['urgency']))
            choice = choices.popleft()
            invocation.return_value(GLib.Variant('(u)', (42,)))
            def respond():
                if choice != 'closed':
                    conn.emit_signal(sender, path, interface, 'ActionInvoked', GLib.Variant('(us)', (42, choice)))
                conn.emit_signal(sender, path, interface, 'NotificationClosed', GLib.Variant('(uu)', (42, 2)))
                return False
            GLib.timeout_add(100, respond)
        elif method == 'CloseNotification':
            invocation.return_value(None)
    except Exception as exc:
        errors.append(str(exc))
        invocation.return_dbus_error('org.koios.FixtureFailure', 'Fixture validation failed')

registration = connection.register_object('/org/freedesktop/Notifications', Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0], handle, None, None)
loop = GLib.MainLoop()
thread = Thread(target=loop.run, daemon=True)
thread.start()
try:
    report = new_report('integrity', ['/private/customer'], 'files')
    report.update(severity='urgent', findings=[{'path':'/private/customer'}])
    finish_report(report)
    notifier = DesktopNotifier()
    notifier.timeout = 5
    for expected in ('details', 'snooze', 'dismiss', 'delivered'):
        assert notifier.show(report, 'urgent_finding') == expected
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        store = Store(root / 'state')
        alerts = Alerts(store)
        target = root / 'private-customer'
        target.write_text('fixture')
        for attempt in (1, 2):
            failed = scan([target], scanner=str(root / 'missing'))
            assert failed['status'] == 'failed'
            failed['attempt'] = attempt
            store.save(failed)
            assert len(alerts.items()) == attempt - 1

        scanner = root / 'fixture-scanner'
        scanner.write_text("""#!/bin/sh
if [ "$1" = --version ]; then echo ClamAV; exit 0; fi
for arg in "$@"; do
    case "$arg" in --file-list=*) read -r file < "${arg#*=}" ;; esac
done
echo "$file: Fixture.Test FOUND"
exit 1
""")
        scanner.chmod(0o700)
        finding = scan([target], scanner=str(scanner))
        assert finding['severity'] == 'urgent', finding
        store.save(finding)
        choices.extend(['dismiss', 'dismiss'])
        for event, heading, urgency in ((finding, 'Urgent finding', 2),
                                        (failed, 'Scan failed after retry', 1)):
            assert Alerts(Store(root / 'state')).deliver_one(notifier)['state'] == 'dismissed', errors
            body, level = received[-1]
            assert heading in body and event['id'] in body and level == urgency
            assert tmp not in body and target.name not in body and 'Fixture.Test' not in body
        assert alerts.deliver_one(notifier) is None
        assert len(received) == 6 and not choices
    assert not errors, errors
    print('Native notification acceptance passed: details, snooze, dismiss, passive close, urgent finding and failed retry; private bus only.')
finally:
    loop.quit()
    thread.join(timeout=5)
    connection.unregister_object(registration)
