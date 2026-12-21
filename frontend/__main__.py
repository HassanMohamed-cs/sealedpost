"""Start the SealedPost app:  python -m frontend"""

import sys

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from .ui import theme
from .ui.login import LoginWindow
from .ui.main_window import ChatWindow


class App:
    def __init__(self) -> None:
        self.login: LoginWindow | None = None
        self.chat: ChatWindow | None = None
        self.show_login()

    def show_login(self) -> None:
        self.login = LoginWindow()
        self.login.logged_in.connect(self.on_login)
        self.login.show()

    def on_login(self, api, user: dict, store) -> None:
        self.chat = ChatWindow(api, user, store)
        self.chat.logged_out.connect(self.show_login)
        self.chat.show()
        self.login.close()


def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName("SealedPost")
    font = QFont()
    font.setFamilies(theme.FONT_FAMILIES)
    app.setFont(font)
    app.setStyleSheet(theme.STYLESHEET)
    _ = App()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
