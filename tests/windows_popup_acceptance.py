"""Exercise the packaged Tk controls on an isolated display."""
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

archive = Path(__file__).resolve().parents[1] / 'dist/koios-windows-amd64.zip'
with tempfile.TemporaryDirectory() as directory:
    with zipfile.ZipFile(archive) as bundle:
        bundle.extract('popup.py', directory)
    subprocess.run([sys.executable, '-I', '-S', '-c', """
import sys
sys.path.insert(0, '.')
import popup
from unittest.mock import patch
from tkinter import Tk
from tkinter.ttk import Button, Label

def descendants(widget):
    for child in widget.winfo_children():
        yield child
        yield from descendants(child)

loop = Tk.mainloop
for label, expected in [('View details', 'details'), ('Remind in 15 minutes', 'snooze'),
                        ('Dismiss', 'dismiss'), (None, 'delivered')]:
    def interact(root):
        root.update_idletasks()
        widgets = list(descendants(root))
        assert any(isinstance(w, Label) and w['text'] == 'Evidence [literal] $name' for w in widgets)
        if label:
            button = next(w for w in widgets if isinstance(w, Button) and w['text'] == label)
            root.after(30, button.invoke)
        else:
            root.after(30, root.destroy)
        loop(root)
    with patch.object(Tk, 'mainloop', interact):
        assert popup.show('Urgent', 'Evidence [literal] $name') == expected
print('Packaged popup actions and window close passed')
"""], cwd=directory, check=True, timeout=15)
