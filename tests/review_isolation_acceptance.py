"""Exercise the production Bubblewrap boundary with synthetic login and private files."""
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from koios_sentinel.review import isolated_command

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    login = root / 'login'
    login.mkdir()
    (login / 'auth.json').write_text('fixture')
    (login / 'config.toml').write_text('private')
    private = root / 'reports.sqlite'
    private.write_text('private')
    workspace = root / 'review'
    workspace.mkdir()
    binary = root / 'test-provider'
    binary.write_text(f"""#!/usr/bin/python3
import os
from pathlib import Path
assert not Path({str(private)!r}).exists()
assert not Path('/home/review/.codex/config.toml').exists()
assert not Path('/run/user').exists()
assert not Path('/etc/passwd').exists()
assert 'OPENAI_API_KEY' not in os.environ
assert 'CODEX_API_KEY' not in os.environ
assert 'DBUS_SESSION_BUS_ADDRESS' not in os.environ
assert Path.cwd() == Path('/work')
auth = Path('/home/review/.codex/auth.json')
assert auth.read_text() == 'fixture'
try:
    auth.write_text('changed')
except OSError:
    pass
else:
    raise AssertionError('login mount was writable')
Path('namespace').write_text(os.readlink('/proc/self/ns/net'))
""")
    binary.chmod(0o700)
    with patch.dict(os.environ, {'CODEX_HOME':str(login), 'OPENAI_API_KEY':'test',
                                'CODEX_API_KEY':'test', 'DBUS_SESSION_BUS_ADDRESS':'test'}):
        for offline in (True, False):
            subprocess.run(isolated_command(binary, workspace, offline), timeout=10, check=True)
            isolated = (workspace / 'namespace').read_text() != os.readlink('/proc/self/ns/net')
            assert isolated == offline
    assert (login / 'auth.json').read_text() == 'fixture'
print('Private fixture and desktop environment excluded, login read-only, network namespaces verified')
