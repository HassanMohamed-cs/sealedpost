"""Login / sign-up screen."""

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (QApplication, QGraphicsDropShadowEffect, QHBoxLayout, QLabel,
                               QLineEdit, QPushButton, QToolButton, QVBoxLayout, QWidget)
from PySide6.QtGui import QColor

from ..api import Api, ApiError
from ..store import load_settings, save_settings
from . import icons, theme


class LoginWindow(QWidget):
    logged_in = Signal(object, dict)  # (Api, user)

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
        self.server = self._field(lay, "SERVER ADDRESS", settings.get("server", "http://127.0.0.1:8000"))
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

        save_settings(server=api.base_url, username=username)
        self.password.clear()
        self.logged_in.emit(api, user)
