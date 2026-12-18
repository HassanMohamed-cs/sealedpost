"""Small line icons drawn with QPainter, so the app needs no image files."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF

_SIZE = 40  # logical canvas; icons are rendered at 2x for sharpness


def _canvas(draw, color: str) -> QIcon:
    pm = QPixmap(_SIZE * 2, _SIZE * 2)
    pm.setDevicePixelRatio(2)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    pen = QPen(QColor(color), 2.6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    draw(p, QColor(color))
    p.end()
    return QIcon(pm)


def search(color: str = "#50555E") -> QIcon:
    def draw(p, c):
        p.drawEllipse(QRectF(10, 10, 16, 16))
        p.drawLine(QPointF(23.5, 23.5), QPointF(30, 30))
    return _canvas(draw, color)


def pencil(color: str = "#50555E") -> QIcon:
    def draw(p, c):
        p.drawPolygon(QPolygonF([QPointF(11, 29), QPointF(12, 24), QPointF(25, 11),
                                 QPointF(29, 15), QPointF(16, 28)]))
        p.drawLine(QPointF(22, 14), QPointF(26, 18))
    return _canvas(draw, color)


def more(color: str = "#50555E") -> QIcon:
    def draw(p, c):
        p.setPen(Qt.NoPen)
        p.setBrush(c)
        for x in (12, 20, 28):
            p.drawEllipse(QPointF(x, 20), 2.4, 2.4)
    return _canvas(draw, color)


def send(color: str = "#FFFFFF") -> QIcon:
    def draw(p, c):
        p.setPen(Qt.NoPen)
        p.setBrush(c)
        p.drawPolygon(QPolygonF([QPointF(10, 11), QPointF(31, 20), QPointF(10, 29), QPointF(13, 20)]))
    return _canvas(draw, color)


def logout(color: str = "#50555E") -> QIcon:
    def draw(p, c):
        path = QPainterPath()
        path.moveTo(19, 11)
        path.lineTo(12, 11)
        path.lineTo(12, 29)
        path.lineTo(19, 29)
        p.drawPath(path)
        p.drawLine(QPointF(17, 20), QPointF(30, 20))
        p.drawLine(QPointF(25, 15), QPointF(30, 20))
        p.drawLine(QPointF(25, 25), QPointF(30, 20))
    return _canvas(draw, color)


def lock(color: str = "#1E5EFF") -> QIcon:
    def draw(p, c):
        p.drawArc(QRectF(13, 8, 14, 16), 0, 180 * 16)
        p.drawLine(QPointF(13, 16), QPointF(13, 19))
        p.drawLine(QPointF(27, 16), QPointF(27, 19))
        p.setBrush(c)
        p.drawRoundedRect(QRectF(10, 19, 20, 14), 3, 3)
    return _canvas(draw, color)
