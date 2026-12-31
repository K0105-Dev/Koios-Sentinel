"""Isolated desktop window. Only display text crosses into this process."""
import json
import sys
import tkinter as tk
from tkinter import ttk


def show(heading, evidence):
    root = tk.Tk()
    root.title('Koios Sentinel')
    root.resizable(False, False)
    panel = ttk.Frame(root, padding=20)
    panel.pack()
    ttk.Label(panel, text=heading, font=('Segoe UI', 14, 'bold'), wraplength=440).pack(anchor='w')
    ttk.Label(panel, text=evidence, wraplength=440, justify='left').pack(anchor='w', pady=16)
    actions = ttk.Frame(panel)
    actions.pack(fill='x')
    result = 'delivered'

    def finish(action):
        nonlocal result
        result = action
        root.destroy()

    for label, action in [('View details', 'details'), ('Remind in 15 minutes', 'snooze'), ('Dismiss', 'dismiss')]:
        ttk.Button(actions, text=label, command=lambda choice=action: finish(choice)).pack(side='left', padx=4)
    root.protocol('WM_DELETE_WINDOW', root.destroy)
    root.bind('<Escape>', lambda _: root.destroy())
    root.after(60000, root.destroy)
    root.attributes('-topmost', True)
    root.after(1500, lambda: root.attributes('-topmost', False))
    root.mainloop()
    return result


if __name__ == '__main__':
    print(show(*json.load(sys.stdin.buffer)))
