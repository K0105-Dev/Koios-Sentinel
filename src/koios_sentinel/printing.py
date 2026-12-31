"""Read local CUPS queue acceptance without submitting a job or resolving an alias."""
import re
import subprocess
import tempfile


def queue_status(alias):
    if not alias:
        return None
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        try:
            result = subprocess.run(['/usr/bin/lpstat', '-h', '/run/cups/cups.sock', '-a'],
                                    stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                                    timeout=5, env={'LC_ALL': 'C'}, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        output.seek(0)
        errors.seek(0)
        data = output.read(65537)
        error = errors.read(256).strip()
        if result.returncode == 1 and not data and error == b'lpstat: No destinations added.':
            return 'no_configured_queues'
        if result.returncode or error or not data or len(data) > 65536:
            return None
        matches = []
        for line in data.splitlines():
            if line.startswith((b' ', b'\t')):
                continue  # Optional rejection reason, which may contain private text.
            match = re.fullmatch(rb'(\S+) (not )?accepting requests since .+', line)
            if not match:
                return None
            if match[1].lower() == alias.encode().lower():
                matches.append('rejecting_jobs' if match[2] else 'accepting_jobs')
        if not matches:
            return 'no_matching_queue' if data[:1] not in (b' ', b'\t') else None
        return matches[0] if len(matches) == 1 else None
