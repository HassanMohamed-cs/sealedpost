"""Plain ws:// WebSocket to the server, running on Qt's event loop.

Reconnects automatically every few seconds if the server goes away.
"""

import json

from PySide6.QtCore import QObject, QTimer, QUrl, Signal
from PySide6.QtWebSockets import QWebSocket


SESSION_ENDED = 4401  # close code: logged out by an admin, account disabled or deleted


class Connection(QObject):
    event = Signal(dict)          # every JSON message from the server
    status_changed = Signal(bool) # True = connected
    session_ended = Signal()      # the server says our login is no longer valid
    unreachable = Signal()        # lost the server or can't reach it (maybe its IP changed)

    def __init__(self, url: str, parent=None) -> None:
        super().__init__(parent)
        self.url = url
        self.connected = False
        self._closing = False
        self.ws = QWebSocket()
        self.ws.connected.connect(self._on_connected)
        self.ws.disconnected.connect(self._on_disconnected)
        self.ws.textMessageReceived.connect(self._on_text)
        self._retry = QTimer(self, interval=3000, singleShot=True)
        self._retry.timeout.connect(self.open)

    def open(self) -> None:
        self._closing = False
        self.ws.open(QUrl(self.url))

    def close(self) -> None:
        self._closing = True
        self._retry.stop()
        self.ws.close()

    def send(self, data: dict) -> bool:
        if not self.connected:
            return False
        self.ws.sendTextMessage(json.dumps(data, ensure_ascii=False))
        return True

    def retry_now(self) -> None:
        self._retry.stop()
        if not self._closing and not self.connected:
            self.ws.abort()
            self.open()

    def _on_connected(self) -> None:
        self.connected = True
        self.status_changed.emit(True)

    def _on_disconnected(self) -> None:
        was_connected = self.connected
        self.connected = False
        if was_connected:
            self.status_changed.emit(False)
        code = self.ws.closeCode()
        if getattr(code, "value", code) == SESSION_ENDED and not self._closing:
            self._closing = True
            self.session_ended.emit()
            return
        if not self._closing:
            self.unreachable.emit()  # the app then checks whether the server moved to a new address
            self._retry.start()

    def _on_text(self, text: str) -> None:
        try:
            self.event.emit(json.loads(text))
        except ValueError:
            pass
