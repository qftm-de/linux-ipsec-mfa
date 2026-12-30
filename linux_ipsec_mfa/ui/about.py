# SPDX-License-Identifier: GPL-2.0-or-later
"""Name, Absender und Links der App an einer Stelle."""

import gi

from linux_ipsec_mfa import __version__

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

APP_ID = "de.linux_ipsec_mfa.Client"
APP_NAME = "linux-ipsec-mfa"
DEVELOPER = "Querfurt Marketing"
WEBSITE = "https://qftm.de/"
REPOSITORY = "https://github.com/qftm-de/linux-ipsec-mfa"


def build_about_dialog() -> Adw.AboutDialog:
    dialog = Adw.AboutDialog(
        application_icon=APP_ID,
        application_name=APP_NAME,
        developer_name=DEVELOPER,
        version=__version__,
        website=WEBSITE,
        issue_url=f"{REPOSITORY}/issues/new/choose",
        license_type=Gtk.License.GPL_2_0,
    )
    dialog.add_link("Quellcode", REPOSITORY)
    dialog.add_legal_section(
        "Archivo", "© 2020 The Archivo Project Authors", Gtk.License.CUSTOM, "SIL OFL 1.1"
    )
    return dialog
