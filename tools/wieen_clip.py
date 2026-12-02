#!/usr/bin/env python3
"""Holds the text in the clipboard of the session.

The clipboard of X11 and Wayland belongs to the process that set it: the
text disappears as soon as the owner exits.  This process sets the text
of a file and stays alive for a while, so a paste in another window
still finds something.
"""
import sys
import tkinter


def main() -> int:
    text = sys.argv[1] if len(sys.argv) > 1 else ""
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 300.0
    root = tkinter.Tk()
    root.withdraw()
    root.clipboard_clear()
    root.clipboard_append(text)
    root.update()
    root.after(int(seconds * 1000), root.destroy)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
