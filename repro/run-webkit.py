"""Load every case page in WebKitGTK (run under xvfb-run)."""
import sys
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import Gtk, GLib, WebKit2

print("webkitgtk %d.%d.%d" % (WebKit2.get_major_version(), WebKit2.get_minor_version(),
                              WebKit2.get_micro_version()), file=sys.stderr)
cases = sys.argv[1:]
win = Gtk.Window()
view = WebKit2.WebView()
win.add(view)
win.show_all()

def step(i=0):
    if i == len(cases):
        Gtk.main_quit()
        return False
    print(f"=== {cases[i]}", flush=True)
    view.load_uri(f"http://localhost:8000/page/{cases[i]}")
    GLib.timeout_add(2500, step, i + 1)
    return False

GLib.idle_add(step)
Gtk.main()
