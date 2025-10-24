#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Thai ID Card Scanner with PyQt6 + SmartCard
# Fixed version with auto AID detection (Issuer Fix + Modern White UI)

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Tuple

# --- PyQt6 Modules ---
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QLineEdit, QTextEdit, QMessageBox, QFileDialog,
    QGridLayout, QSizePolicy, QGroupBox
)
from PyQt6.QtCore import QObject, QThread, pyqtSignal, Qt
from PyQt6.QtGui import QPixmap, QFont

# --- Smartcard Modules ---
try:
    from smartcard.System import readers
    from smartcard.util import toHexString
except ImportError:
    print("Error: 'python-smartcard' library not found. Please install it:")
    print("pip install python-smartcard")
    sys.exit(1)

# --- QSS Stylesheet (Modern Clean White) ---
QSS_STYLE = """
QWidget {
    background-color: #F7F9FC; /* พื้นหลังสีขาวอ่อนนุ่ม */
    color: #34495E; /* ข้อความสีน้ำเงินเข้ม */
    font-family: 'Inter', 'Segoe UI', 'Tahoma', sans-serif;
    font-size: 10pt;
}

/* GroupBox and Container Styles (Card/Box Design) */
QGroupBox {
    background-color: white;
    border: 1px solid #E0E7FF; /* เส้นขอบสีน้ำเงินอ่อน */
    border-radius: 12px; /* ขอบโค้งมน */
    margin-top: 20px;
    padding: 15px;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    padding: 0 10px;
    color: #1E40AF; /* สีน้ำเงินเข้ม */
    font-size: 14pt;
    font-weight: 700;
}
#TitleLabel {
    font-size: 20pt;
    font-weight: 800;
    color: #1E40AF;
    margin-bottom: 20px;
}

/* Input Fields */
QLineEdit, QTextEdit {
    background-color: #F1F4F8; /* พื้นหลัง Input สีเทาอ่อนมาก */
    border: 1px solid #D1D9E6;
    color: #2C3E50;
    border-radius: 6px; 
    padding: 10px 12px;
    font-size: 10pt;
    min-height: 25px;
}
QTextEdit { 
    min-height: 80px; 
    padding: 8px;
}

/* Labels */
QLabel {
    color: #566578; /* สีข้อความ Label */
}
QLabel#FieldLabel {
    font-weight: 600;
    color: #34495E;
}

/* Buttons */
QPushButton {
    background-color: #1E40AF; /* สีน้ำเงินเข้มหลัก */
    color: white;
    border: none;
    border-radius: 8px;
    padding: 14px 25px;
    font-weight: bold;
    font-size: 12pt;
    box-shadow: 0 4px 10px rgba(30, 64, 175, 0.3); /* เงาสีน้ำเงิน */
}
QPushButton:hover {
    background-color: #1D4ED8; 
    box-shadow: 0 6px 12px rgba(30, 64, 175, 0.4);
}
QPushButton:disabled {
    background-color: #AAB7D0;
    color: #E0E7FF;
    box-shadow: none;
}

/* Photo Box */
#PhotoLabel {
    border: 4px dashed #93C5FD; /* กรอบเส้นประสีฟ้าอ่อน */
    background-color: #F1F4F8;
    border-radius: 10px;
    min-width: 280px;
    min-height: 350px;
    margin-bottom: 10px;
    color: #7B8A9E;
    font-style: italic;
    font-weight: 500;
    font-size: 14pt;
}

/* Main Window/Container */
QWidget#CentralWidget {
    padding: 30px;
}
"""


# --- Utility Functions (Issuer Fix Applied) ---
def load_stylesheet(app):
    app.setStyleSheet(QSS_STYLE)


def thai2unicode(data: List[int]) -> str:
    """Decode TIS-620 bytes to Unicode and clean up the result (FIXED)."""
    # **FIX: จัดการ Null Bytes (0x00) และ Space (0x20) ก่อน decode**
    cleaned_data = [b if b not in (0x00, 0x20) else 0x20 for b in data]

    result = bytes(cleaned_data).decode('tis-620', errors='replace')

    # แทนที่สัญลักษณ์ที่ไม่ต้องการและ trim space
    return result.replace('#', ' ').replace('\x00', '').replace('\r', ' ').strip()


def format_date(date_str: str) -> str:
    """Convert YYYYMMDD to DD/MM/YYYY."""
    date_str = date_str.strip()
    if len(date_str) == 8 and date_str.isdigit():
        return f"{date_str[6:8]}/{date_str[4:6]}/{date_str[0:4]}"
    return date_str


@dataclass(frozen=True)
class APDUCommand:
    ins: List[int]
    label: str
    decoder: Callable[[List[int]], str] = thai2unicode


class SmartCardError(Exception):
    pass


# --- Smart Card Logic (เหมือนเดิม) ---
class SmartCardConnection:
    def __init__(self, connection):
        self.conn = connection
        self.get_response_apdu_prefix: List[int] = []

    def connect(self) -> None:
        self.conn.connect()
        atr = self.conn.getATR()
        self.get_response_apdu_prefix = [0x00, 0xC0, 0x00, 0x01] if atr[:2] == [0x3B, 0x67] else [0x00, 0xC0, 0x00,
                                                                                                  0x00]

    def transmit(self, apdu: List[int]) -> Tuple[List[int], int, int]:
        return self.conn.transmit(apdu)

    def disconnect(self):
        if self.conn:
            self.conn.disconnect()


@dataclass
class IDCardData:
    cid: str = ""
    th_fullname: str = ""
    en_fullname: str = ""
    dob: str = ""
    gender: str = ""
    issuer: str = ""
    issue_date: str = ""
    expire_date: str = ""
    address: str = ""
    photo_bytes: Optional[bytearray] = None


class SmartCardReader:
    AID_LIST = [
        [0x00, 0x00, 0x00, 0x00, 0x54, 0x48, 0x00, 0x01],
        [0xA0, 0x00, 0x00, 0x00, 0x54, 0x48, 0x00, 0x01],
        [0xA0, 0x00, 0x00, 0x00, 0x54, 0x48, 0x4E, 0x01],
    ]

    APDU_SELECT_COMMAND = [0x00, 0xA4, 0x04, 0x00, 0x08]
    SW_SUCCESS = [0x90, 0x00]

    def __init__(self, reader):
        self.reader = reader

    def _get_data_with_get_response(self, conn: SmartCardConnection, command_apdu: List[int]) -> List[int]:
        data, sw1, sw2 = conn.transmit(command_apdu)
        if [sw1, sw2] == self.SW_SUCCESS:
            return data
        elif sw1 == 0x61:
            expected_len = sw2
            get_response_apdu = conn.get_response_apdu_prefix + [expected_len]
            data, sw1, sw2 = conn.transmit(get_response_apdu)
            if [sw1, sw2] != self.SW_SUCCESS:
                raise SmartCardError(f"GET RESPONSE failed: {sw1:02X} {sw2:02X}")
            return data
        else:
            raise SmartCardError(f"APDU failed: {sw1:02X} {sw2:02X}")

    def _read_field(self, conn: SmartCardConnection, cmd: APDUCommand) -> str:
        return cmd.decoder(self._get_data_with_get_response(conn, cmd.ins))

    def _read_photo(self, conn: SmartCardConnection, segments: int = 20) -> Optional[bytearray]:
        photo_data = bytearray()
        for i in range(1, segments + 1):
            p1_byte = i & 0xFF
            p2_byte = (0x7C - i) & 0xFF
            cmd = [0x80, 0xB0, p1_byte, p2_byte, 0x02, 0x00, 0xFF]
            try:
                photo_data.extend(self._get_data_with_get_response(conn, cmd))
            except SmartCardError:
                break
        return photo_data if len(photo_data) > 1024 else None

    def read_card(self) -> IDCardData:
        conn = SmartCardConnection(self.reader.createConnection())
        try:
            conn.connect()

            # 🔍 Auto-detect correct AID
            for aid in self.AID_LIST:
                apdu = self.APDU_SELECT_COMMAND + aid
                _, sw1, sw2 = conn.transmit(apdu)
                if [sw1, sw2] == self.SW_SUCCESS:
                    break
                elif sw1 == 0x61:
                    get_response_apdu = conn.get_response_apdu_prefix + [sw2]
                    _, res_sw1, res_sw2 = conn.transmit(get_response_apdu)
                    if [res_sw1, res_sw2] == self.SW_SUCCESS:
                        break
            else:
                raise SmartCardError("Failed to select any valid Thai ID Applet")

            # --- Read Data ---
            commands = [
                APDUCommand([0x80, 0xB0, 0x00, 0x04, 0x02, 0x00, 0x0D], "cid"),
                APDUCommand([0x80, 0xB0, 0x00, 0x11, 0x02, 0x00, 0x64], "th_fullname"),
                APDUCommand([0x80, 0xB0, 0x00, 0x75, 0x02, 0x00, 0x64], "en_fullname"),
                APDUCommand([0x80, 0xB0, 0x00, 0xD9, 0x02, 0x00, 0x08], "dob"),
                APDUCommand([0x80, 0xB0, 0x00, 0xE1, 0x02, 0x00, 0x01], "gender"),
                APDUCommand([0x80, 0xB0, 0x00, 0xF6, 0x02, 0x00, 0x64], "issuer"),
                APDUCommand([0x80, 0xB0, 0x01, 0x67, 0x02, 0x00, 0x08], "issue_date"),
                APDUCommand([0x80, 0xB0, 0x01, 0x6F, 0x02, 0x00, 0x08], "expire_date"),
                APDUCommand([0x80, 0xB0, 0x15, 0x79, 0x02, 0x00, 0x64], "address"),
            ]

            card_data = IDCardData()
            for cmd in commands:
                setattr(card_data, cmd.label, self._read_field(conn, cmd))

            card_data.photo_bytes = self._read_photo(conn)
            return card_data

        finally:
            conn.disconnect()


# --- PyQt6 Worker and GUI ---
class ReaderWorker(QObject):
    finished = pyqtSignal(IDCardData)
    error = pyqtSignal(str)

    def __init__(self, reader):
        super().__init__()
        self.reader = reader

    def run(self):
        try:
            data = SmartCardReader(self.reader).read_card()
            self.finished.emit(data)
        except Exception as e:
            self.error.emit(str(e))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Thai ID Card Scanner - Modern Clean UI")
        self.setGeometry(200, 100, 1000, 750)  # ปรับขนาด
        self.card_data = IDCardData()
        self.photo_bytes = None
        self.init_ui()

    def create_field_layout(self, label_text, key, is_textarea=False):
        """Helper function to create a labeled input field."""
        lbl = QLabel(label_text)
        lbl.setObjectName("FieldLabel")
        if is_textarea:
            edit = QTextEdit()
            edit.setReadOnly(True)
            edit.setFixedHeight(90)
        else:
            edit = QLineEdit()
            edit.setReadOnly(True)

        self.data_fields[key] = edit

        container = QVBoxLayout()
        container.addWidget(lbl)
        container.addWidget(edit)
        return container

    def init_ui(self):
        central = QWidget()
        central.setObjectName("CentralWidget")
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Main Header
        header = QLabel("THAI NATIONAL ID CARD SCANNER")
        header.setObjectName("TitleLabel")
        header.setAlignment(Qt.AlignmentFlag.AlignCenter)
        main_layout.addWidget(header)
        main_layout.addSpacing(10)

        # Content Area: QHBoxLayout
        content_layout = QHBoxLayout()
        content_layout.setContentsMargins(30, 0, 30, 30)
        content_layout.setSpacing(35)

        # ----------------- Left Panel: Photo & Buttons -----------------
        left_box = QGroupBox("รูปถ่ายประชาชน")
        left_layout = QVBoxLayout(left_box)
        left_layout.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignCenter)

        self.photo_label = QLabel("กรุณากด SCAN CARD\nเพื่อเริ่มอ่านข้อมูล")
        self.photo_label.setObjectName("PhotoLabel")
        self.photo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.photo_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
        left_layout.addWidget(self.photo_label)

        self.scan_button = QPushButton("🪪 SCAN CARD")
        self.save_button = QPushButton("💾 SAVE PHOTO (JPEG)")
        self.save_button.setEnabled(False)
        left_layout.addSpacing(15)
        left_layout.addWidget(self.scan_button)
        left_layout.addWidget(self.save_button)

        content_layout.addWidget(left_box, 1)

        # ----------------- Right Panel: Data Fields -----------------
        right_box = QGroupBox("ข้อมูลบัตรประชาชน")
        right_layout = QVBoxLayout(right_box)

        self.data_fields = {}

        # 1. Full-width Fields (CID, Fullnames)
        right_layout.addLayout(self.create_field_layout("เลขบัตรประชาชน", "CID"))
        right_layout.addLayout(self.create_field_layout("ชื่อ-สกุล (ไทย)", "TH Fullname"))
        right_layout.addLayout(self.create_field_layout("ชื่อ-สกุล (อังกฤษ)", "EN Fullname"))
        right_layout.addSpacing(15)

        # 2. Two-Column Fields (Metadata)
        metadata_grid = QGridLayout()
        metadata_grid.setSpacing(15)

        # Row 1: Date of Birth / Gender
        metadata_grid.addLayout(self.create_field_layout("วันเกิด", "Date of birth"), 0, 0)
        metadata_grid.addLayout(self.create_field_layout("เพศ", "Gender"), 0, 1)

        # Row 2: Issue Date / Expire Date
        metadata_grid.addLayout(self.create_field_layout("วันที่ออกบัตร", "Issue Date"), 1, 0)
        metadata_grid.addLayout(self.create_field_layout("วันหมดอายุ", "Expire Date"), 1, 1)

        # Row 3: Card Issuer (Full width for emphasis)
        metadata_grid.addLayout(self.create_field_layout("ผู้ออกบัตร", "Card Issuer"), 2, 0, 1, 2)

        right_layout.addLayout(metadata_grid)
        right_layout.addSpacing(15)

        # 3. Address (Text Area)
        right_layout.addLayout(self.create_field_layout("ที่อยู่", "Address", is_textarea=True))

        content_layout.addWidget(right_box, 2)
        main_layout.addLayout(content_layout)

        # Connect Signals
        self.scan_button.clicked.connect(self.start_scan)
        self.save_button.clicked.connect(self.save_photo)
        self.photo_label.resizeEvent = self.on_photo_label_resize

        # --- Worker and Data Handling Functions (เหมือนเดิม) ---

    def on_photo_label_resize(self, event):
        """Custom resize event handler to scale the image properly."""
        super(MainWindow, self).resizeEvent(event)
        if self.card_data.photo_bytes:
            pixmap = QPixmap()
            if pixmap.loadFromData(bytes(self.card_data.photo_bytes), "JPG"):
                self.photo_label.setPixmap(
                    pixmap.scaled(
                        self.photo_label.size(),
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation
                    )
                )

    def start_scan(self):
        self.scan_button.setEnabled(False)
        self.scan_button.setText("กำลังสแกน...")
        self.photo_label.setText("กำลังเชื่อมต่อเครื่องอ่าน...")

        try:
            reader_list = readers()
            if not reader_list:
                raise SmartCardError("ไม่พบเครื่องอ่านบัตร กรุณาตรวจสอบการเชื่อมต่อ")

            selected = reader_list[0]
            self.photo_label.setText(f"พบเครื่องอ่าน: {selected}\nกำลังอ่านข้อมูล...")

            # Setup Thread
            self.thread = QThread()
            self.worker = ReaderWorker(selected)
            self.worker.moveToThread(self.thread)
            self.thread.started.connect(self.worker.run)
            self.worker.finished.connect(self.on_finished)
            self.worker.error.connect(self.on_error)
            self.worker.finished.connect(self.thread.quit)
            self.worker.error.connect(self.thread.quit)
            self.thread.start()

        except Exception as e:
            self.on_error(str(e))

    def on_finished(self, data: IDCardData):
        self.card_data = data
        # จัดการข้อมูลที่ถูกอ่านมา
        self.data_fields["CID"].setText(data.cid)
        self.data_fields["TH Fullname"].setText(data.th_fullname)
        self.data_fields["EN Fullname"].setText(data.en_fullname)
        self.data_fields["Date of birth"].setText(format_date(data.dob))
        gender_map = {"1": "ชาย", "2": "หญิง"}
        self.data_fields["Gender"].setText(gender_map.get(data.gender.strip(), data.gender))
        self.data_fields["Issue Date"].setText(format_date(data.issue_date))
        self.data_fields["Expire Date"].setText(format_date(data.expire_date))
        self.data_fields["Card Issuer"].setText(data.issuer)  # <-- ควรแสดงผลแล้ว
        self.data_fields["Address"].setText(data.address)

        if data.photo_bytes and len(data.photo_bytes) > 1024:
            pixmap = QPixmap()
            if pixmap.loadFromData(bytes(data.photo_bytes), "JPG"):
                self.photo_label.setPixmap(pixmap.scaled(
                    self.photo_label.size(),
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation
                ))
                self.save_button.setEnabled(True)
            else:
                self.photo_label.setText("ข้อมูลรูปภาพไม่ถูกต้อง")
        else:
            self.photo_label.setText("ไม่พบรูปถ่ายในบัตร")

        self.scan_button.setEnabled(True)
        self.scan_button.setText("🪪 SCAN CARD")

    def on_error(self, msg: str):
        QMessageBox.critical(self, "เกิดข้อผิดพลาด", f"❌ ไม่สามารถอ่านบัตรได้\nรายละเอียด: {msg}")
        self.photo_label.setText("ERROR: กรุณาเสียบบัตรหรือเชื่อมต่อเครื่องอ่าน")
        self.scan_button.setEnabled(True)
        self.scan_button.setText("🪪 SCAN CARD")

    def save_photo(self):
        if not self.card_data.photo_bytes:
            QMessageBox.warning(self, "คำเตือน", "ไม่มีรูปภาพให้บันทึก")
            return

        cid_filename = self.card_data.cid.replace(" ", "") or "citizen_photo"
        file_path, _ = QFileDialog.getSaveFileName(self, "บันทึกรูปถ่าย", f"{cid_filename}.jpg", "JPEG Files (*.jpg)")

        if file_path:
            try:
                Path(file_path).write_bytes(self.card_data.photo_bytes)
                QMessageBox.information(self, "บันทึกสำเร็จ", f"บันทึกรูปภาพแล้วที่:\n{file_path}")
            except Exception as e:
                QMessageBox.critical(self, "บันทึกไม่สำเร็จ", f"ไม่สามารถบันทึกไฟล์ได้:\n{  e}")


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setFont(QFont('Segoe UI', 10))
    load_stylesheet(app)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())