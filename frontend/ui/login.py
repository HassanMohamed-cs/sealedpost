"""Login / sign-up screen."""

import re
import socket
import threading
from urllib.parse import urlparse

from PySide6.QtCore import QSize, Qt, QTimer, Signal
from PySide6.QtWidgets import (QApplication, QGraphicsDropShadowEffect, QHBoxLayout, QInputDialog,
                               QLabel, QLineEdit, QMessageBox, QPushButton, QToolButton, QVBoxLayout, QWidget)
from PySide6.QtGui import QColor

from ..api import Api, ApiError, normalize_url
from ..discovery import find_servers
from ..store import LocalStore, load_settings, save_settings
from ..vault import WrongPassword
from . import icons, theme


USERNAME_RULE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def server_reachable(url: str, timeout: float = 0.6) -> bool:
    """Quick check that something is listening at the server address."""
    try:
        u = urlparse(normalize_url(url))
        with socket.create_connection((u.hostname, u.port or 80), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


class LoginWindow(QWidget):
    logged_in = Signal(object, dict, object)  # (Api, user, LocalStore)
    _found = Signal(list, bool)       # (servers, automatic): result of a network search

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("loginRoot")
        self.setAttribute(Qt.WA_StyledBackground)
        self.setWindowTitle("SealedPost")
        self.resize(1000, 700)
        self.signup_mode = False

        card = QWidget()
        card.setObjectName("loginCard")
        card.setAttribute(Qt.WA_StyledBackground)
        card.setFixedWidth(400)
        shadow = QGraphicsDropShadowEffect(blurRadius=40, xOffset=0, yOffset=8)
        shadow.setColor(QColor(20, 30, 60, 28))
        card.setGraphicsEffect(shadow)

        lay = QVBoxLayout(card)
        lay.setContentsMargins(36, 34, 36, 30)
        lay.setSpacing(6)

        logo = QToolButton()
        logo.setIcon(icons.lock("#FFFFFF"))
        logo.setIconSize(QSize(28, 28))
        logo.setFixedSize(56, 56)
        logo.setStyleSheet(f"background: {theme.ACCENT}; border: none; border-radius: 16px;")
        lay.addWidget(logo, 0, Qt.AlignHCenter)
        brand = QLabel("SealedPost")
        brand.setObjectName("brand")
        brand.setAlignment(Qt.AlignCenter)
        lay.addSpacing(6)
        lay.addWidget(brand)
        lay.addSpacing(14)

        self.title = QLabel()
        self.title.setObjectName("loginTitle")
        self.title.setAlignment(Qt.AlignCenter)
        self.subtitle = QLabel()
        self.subtitle.setObjectName("loginSubtitle")
        self.subtitle.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.title)
        lay.addWidget(self.subtitle)
        lay.addSpacing(16)

        settings = load_settings()
        server_head = QHBoxLayout()
        server_label = QLabel("SERVER ADDRESS")
        server_label.setObjectName("fieldLabel")
        self.find_btn = QPushButton("Find")
        self.find_btn.setObjectName("link")
        self.find_btn.setCursor(Qt.PointingHandCursor)
        self.find_btn.setToolTip("Search this network for a SealedPost server")
        self.find_btn.clicked.connect(lambda: self.find_server(automatic=False))
        server_head.addWidget(server_label)
        server_head.addStretch()
        server_head.addWidget(self.find_btn)
        lay.addSpacing(6)
        lay.addLayout(server_head)
        self.server = QLineEdit(settings.get("server", "http://127.0.0.1:8000"))
        self.server.setObjectName("field")
        lay.addWidget(self.server)
        self.server_note = QLabel("")
        self.server_note.setObjectName("loginSubtitle")
        self.server_note.setWordWrap(True)
        self.server_note.hide()
        lay.addWidget(self.server_note)
        self.username = self._field(lay, "USERNAME", settings.get("username", ""))
        self.display_label, self.display_name = self._field(lay, "DISPLAY NAME", "", with_label=True)
        self.password = self._field(lay, "PASSWORD", "")
        self.password.setEchoMode(QLineEdit.Password)
        for f in (self.server, self.username, self.display_name, self.password):
            f.returnPressed.connect(self.submit)

        self.error = QLabel("")
        self.error.setObjectName("errorLabel")
        self.error.setWordWrap(True)
        lay.addWidget(self.error)
        lay.addSpacing(6)

        self.primary = QPushButton()
        self.primary.setObjectName("primary")
        self.primary.setCursor(Qt.PointingHandCursor)
        self.primary.clicked.connect(self.submit)
        lay.addWidget(self.primary)
        lay.addSpacing(8)

        switch_row = QHBoxLayout()
        self.switch_text = QLabel()
        self.switch_text.setObjectName("loginSubtitle")
        self.switch_btn = QPushButton()
        self.switch_btn.setObjectName("link")
        self.switch_btn.setCursor(Qt.PointingHandCursor)
        self.switch_btn.clicked.connect(self.toggle_mode)
        switch_row.addStretch()
        switch_row.addWidget(self.switch_text)
        switch_row.addWidget(self.switch_btn)
        switch_row.addStretch()
        lay.addLayout(switch_row)

        root = QVBoxLayout(self)
        root.addStretch()
        root.addWidget(card, 0, Qt.AlignHCenter)
        root.addStretch()

        self._apply_mode()
        (self.password if self.username.text() else self.username).setFocus()

        # On a new device the saved address is usually wrong: look for the server once at start-up.
        self._found.connect(self._on_found)
        QTimer.singleShot(300, self._check_saved_server)

    # ---- finding the server on the network -----------------------------------
    def _note(self, text: str) -> None:
        self.server_note.setText(text)
        self.server_note.setVisible(bool(text))

    def _check_saved_server(self) -> None:
        url = self.server.text().strip()
        threading.Thread(target=lambda: None if url and server_reachable(url)
                         else self._found.emit(find_servers(), True), daemon=True).start()

    def find_server(self, automatic: bool = False) -> None:
        self.find_btn.setEnabled(False)
        self.find_btn.setText("Searching…")
        threading.Thread(target=lambda: self._found.emit(find_servers(), automatic), daemon=True).start()

    def _on_found(self, servers: list, automatic: bool) -> None:
        self.find_btn.setEnabled(True)
        self.find_btn.setText("Find")
        if not servers:
            if not automatic:
                self._note("No server found on this network. Check that the server is running and that "
                           "both devices are on the same Wi-Fi, or type its address (the server window shows it).")
            return
        known = load_settings().get("server_id")
        servers = sorted(servers, key=lambda s: s.get("server_id") != known)  # our usual server first
        url = servers[0]["url"]
        self.server.setText(url)
        more = f" ({len(servers)} servers found, using the first.)" if len(servers) > 1 else ""
        self._note(f"Found the server at {url}.{more}")

    def _field(self, lay, label: str, value: str, with_label: bool = False):
        lab = QLabel(label)
        lab.setObjectName("fieldLabel")
        edit = QLineEdit(value)
        edit.setObjectName("field")
        lay.addSpacing(6)
        lay.addWidget(lab)
        lay.addWidget(edit)
        return (lab, edit) if with_label else edit

    def _apply_mode(self) -> None:
        s = self.signup_mode
        self.title.setText("Create account" if s else "Welcome back")
        self.subtitle.setText("Sign up to start chatting securely" if s else "Log in to continue chatting")
        self.primary.setText("Sign up" if s else "Log in")
        self.switch_text.setText("Already have an account?" if s else "Don't have an account?")
        self.switch_btn.setText("Log in" if s else "Sign up")
        self.display_label.setVisible(s)
        self.display_name.setVisible(s)
        self.error.setText("")

    def toggle_mode(self) -> None:
        self.signup_mode = not self.signup_mode
        self._apply_mode()

    def submit(self) -> None:
        server = self.server.text().strip()
        username = self.username.text().strip().lower()
        password = self.password.text()
        display = self.display_name.text().strip() or username
        if not server or not username or not password:
            self.error.setText("Please fill in all fields.")
            return
        if self.signup_mode:
            if not USERNAME_RULE.match(username):
                self.error.setText("Usernames are 3 to 32 characters: letters, numbers, dots, dashes "
                                   "and underscores (no spaces).")
                return
            if len(password) < 4:
                self.error.setText("The password needs at least 4 characters.")
                return
            if len(display) > 64:
                self.error.setText("The display name can be at most 64 characters.")
                return

        self.primary.setEnabled(False)
        self.error.setText("")
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            api = Api(server)
            if self.signup_mode:
                api.register(username, display, password)
            user = api.login(username, password)
        except ApiError as e:
            self.error.setText(str(e))
            return
        finally:
            QApplication.restoreOverrideCursor()
            self.primary.setEnabled(True)

        store = self._open_store(api, username, password, user.get("account"))
        if store is None:
            api.logout()
            return
        save_settings(server=api.base_url, username=username, server_id=api.server_id)
        self.password.clear()
        self.logged_in.emit(api, user, store)

    def _open_store(self, api: Api, username: str, password: str, account: str | None) -> LocalStore | None:
        """Unlock this user's data on this device. None if the user cancelled."""
        old = None
        while True:
            try:
                return LocalStore(api.base_url, username, password, api.server_id, old_password=old,
                                  account=account, just_signed_up=self.signup_mode)
            except WrongPassword:
                pass
            old, ok = QInputDialog.getText(
                self, "Unlock your saved keys",
                "Your keys and messages on this device are locked with your previous password.\n"
                + ("That password is not right. Try again, " if old is not None else "Enter it to unlock them, ")
                + "or press Cancel for other options.", QLineEdit.Password)
            if ok:
                continue
            answer = QMessageBox.question(
                self, "Start without the old data?",
                "Continue with new keys on this device? Older encrypted messages will not be readable here. "
                "The locked file is kept, not deleted.")
            if answer != QMessageBox.Yes:
                return None
            LocalStore.set_aside(api.base_url, username, api.server_id)
            old = None
