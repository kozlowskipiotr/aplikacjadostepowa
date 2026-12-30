"""Consistent, prominent validation messages in the desktop GUI."""
from PySide6 import QtCore as C, QtWidgets as W

ERROR_STYLE = 'color:#ff7373;font-size:17px;font-weight:700;'


def set_message(widget, text, error=False):
    """Show plain text in a label, highlighted when it is an error."""
    widget.setTextFormat(C.Qt.PlainText)
    widget.setWordWrap(True)
    widget.setStyleSheet(ERROR_STYLE if error else '')
    widget.setText(text)


def style_warning(dialog):
    """Apply the prominent error style to a message box."""
    dialog.setTextFormat(C.Qt.PlainText)
    dialog.setStyleSheet(
        'QLabel#qt_msgbox_label, QLabel#qt_msgbox_informativelabel {'
        + ERROR_STYLE + '}')


def warning(parent, title, text):
    """Show a modal warning with an OK button."""
    dialog = W.QMessageBox(parent)
    dialog.setWindowTitle(title)
    dialog.setIcon(W.QMessageBox.Warning)
    dialog.setText(text)
    dialog.setStandardButtons(W.QMessageBox.Ok)
    style_warning(dialog)
    return dialog.exec()
