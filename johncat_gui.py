import sys, subprocess, re
from PyQt6.QtGui import QTextCursor
from pathlib import Path

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QFormLayout,
    QPushButton, QLabel, QLineEdit, QTextEdit, QComboBox, QFileDialog,
    QGroupBox, QSpinBox, QTabWidget, QMessageBox, QCheckBox,
    QSplitter, QScrollArea, QFrame,
    QGridLayout,
)
from PyQt6.QtCore import Qt, QSettings, QThread, pyqtSignal, QProcess

from i18n import t
from command_builder import build_common_args, MASK_ATTACK_MODES

BASE_DIR = Path(__file__).resolve().parent
CMD_SCRIPT = BASE_DIR / "johncat_cmd.py"

# (mode value, i18n key, minimum hashcat version required)
# Single source of truth for the Attack mode (-a) combobox: always emitted
# in ascending numeric order regardless of table order, so entries can be
# added here in any order without re-introducing a display-order bug.
ATTACK_MODES = [
    ("0", "attack_0", (0, 0, 0)),
    ("1", "attack_1", (0, 0, 0)),
    ("3", "attack_3", (0, 0, 0)),
    ("4", "attack_4", (8, 0, 0)),
    ("5", "attack_5", (8, 0, 0)),
    ("6", "attack_6", (0, 0, 0)),
    ("7", "attack_7", (0, 0, 0)),
    ("8", "attack_8", (8, 0, 0)),
    ("9", "attack_9", (8, 0, 0)),
    ("10", "attack_10", (8, 1, 0)),
    ("12", "attack_12", (8, 0, 0)),
    ("13", "attack_13", (8, 1, 0)),
]


class Worker(QThread):
    result = pyqtSignal(str, str)
    chunk = pyqtSignal(str)

    def __init__(self, args, lang="en", stream=False):
        super().__init__()
        self.args = args
        self.lang = lang
        self.stream = stream

    def run(self):
        import io, os, sys, contextlib
        os.environ["JOHNCAT_LANG"] = self.lang
        os.environ["PYTHONUTF8"] = "1"
        os.environ["PYTHONIOENCODING"] = "utf-8"

        import johncat_cmd

        class _Stream:
            def __init__(self, emit):
                self.emit = emit
                self.buf = ""
            def write(self, s):
                if not s:
                    return 0
                self.buf += s
                while chr(10) in self.buf:
                    line, self.buf = self.buf.split(chr(10), 1)
                    self.emit(line + chr(10))
                return len(s)
            def flush(self):
                if self.buf:
                    self.emit(self.buf)
                    self.buf = ""
            def isatty(self):
                return False

        if self.stream:
            out_stream = _Stream(self.chunk.emit)
            err_stream = _Stream(self.chunk.emit)
        else:
            out_stream = io.StringIO()
            err_stream = io.StringIO()

        old_argv = sys.argv[:]
        sys.argv = ["johncat_cmd.py", *self.args]
        exit_code = 0
        try:
            with contextlib.redirect_stdout(out_stream), contextlib.redirect_stderr(err_stream):
                try:
                    exit_code = johncat_cmd.main()
                except SystemExit as e:
                    exit_code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except Exception as e:
            try:
                err_stream.write(str(e))
            except Exception:
                pass
        finally:
            sys.argv = old_argv

        if self.stream:
            try:
                out_stream.flush()
                err_stream.flush()
            except Exception:
                pass
            self.result.emit("", "")
        else:
            self.result.emit(out_stream.getvalue(), err_stream.getvalue())

class VersionDetector(QThread):
    result = pyqtSignal(tuple)

    def __init__(self, hashcat_path):
        super().__init__()
        self.hashcat_path = hashcat_path

    def run(self):
        import subprocess, re, sys
        try:
            r = subprocess.run(
                [self.hashcat_path, "--version"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            )
            m = re.search(r"v(\d+)\.(\d+)\.(\d+)", r.stdout)
            if m:
                self.result.emit(tuple(int(x) for x in m.groups()))
                return
        except Exception:
            pass
        self.result.emit((0, 0, 0))


class DeviceDetector(QThread):
    """`hashcat -I` を実行し、デバイス一覧を [(id, label), ...] で返す"""
    result = pyqtSignal(list)
    error = pyqtSignal(str)

    def __init__(self, hashcat_path):
        super().__init__()
        self.hashcat_path = hashcat_path

    def run(self):
        import os
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        try:
            r = subprocess.run(
                [self.hashcat_path, "-I"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                env=env,
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            )
            if not r.stdout and r.returncode != 0:
                self.error.emit(r.stderr.strip() or f"hashcat -I exit {r.returncode}")
                return
            devices = self._parse(r.stdout)
            self.result.emit(devices)
        except FileNotFoundError:
            self.error.emit(f"not found: {self.hashcat_path}")
        except Exception as e:
            self.error.emit(str(e))

    def _parse(self, text):
        devices = []
        api = None
        current_id = None
        current_name = None
        current_type = None

        def flush():
            nonlocal current_id, current_name, current_type
            if current_id is not None and current_name is not None:
                t_ = current_type or ("GPU" if api == "CUDA" else "?")
                devices.append((current_id, f"#{current_id}: {current_name} [{api}, {t_}]"))
            current_id = None
            current_name = None
            current_type = None

        for line in text.splitlines():
            s = line.strip()
            if s.startswith("CUDA Info"):
                flush(); api = "CUDA"; continue
            if s.startswith("OpenCL Info"):
                flush(); api = "OpenCL"; continue
            if s.startswith("OpenCL Platform ID #"):
                flush(); continue
            m = re.match(r"Backend Device ID #(\d+)", s)
            if m:
                flush(); current_id = int(m.group(1)); continue
            if current_id is not None:
                m = re.match(r"Name\.+:\s*(.+)$", s)
                if m:
                    current_name = m.group(1).strip(); continue
                m = re.match(r"Type\.+:\s*(.+)$", s)
                if m:
                    current_type = m.group(1).strip(); continue
        flush()
        devices.sort(key=lambda x: x[0])
        return devices


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setAcceptDrops(True)
        self.settings = QSettings("JohnCat", "JohnCatGUI")
        self.lang = self.settings.value("lang", "ja", type=str)
        self._trs = []
        self._pending_increment = False
        self._streaming = False
        self.process = None
        self.hashcat_version = None
        self._version_detector = None
        self._detector = None
        self._build_ui()
        self._load_settings()
        self._retranslate()
        self._update_mask_state()
        # 起動時に hashcat パスが設定されていれば自動検出
        if self.hashcat_edit.text().strip():
            self._refresh_devices()

    def _add_tr(self, widget, key, setter="setText"):
        self._trs.append((widget, key, setter))

    def _wrap(self, layout):
        w = QWidget()
        layout.setContentsMargins(0, 0, 0, 0)
        w.setLayout(layout)
        return w

    def _build_ui(self):
        central = QWidget(); self.setCentralWidget(central)
        outer = QHBoxLayout(central)

        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)
        left_layout.setContentsMargins(0, 0, 0, 0)

        top = QHBoxLayout()
        self.lang_label = QLabel(); self._add_tr(self.lang_label, "language")
        self.lang_combo = QComboBox()
        self.lang_combo.addItems(["日本語", "English", "中文"])
        self.lang_combo.setCurrentIndex({"ja": 0, "en": 1, "zh": 2}.get(self.lang, 0))
        self.lang_combo.currentIndexChanged.connect(self._on_lang_changed)
        top.addWidget(self.lang_label); top.addWidget(self.lang_combo); top.addStretch()
        left_layout.addLayout(top)

        self.input_group = QGroupBox()
        self._add_tr(self.input_group, "input_group", "setTitle")
        ig = QVBoxLayout(self.input_group)
        self.input_tabs = QTabWidget()
        self.input_tabs.setMinimumHeight(160)

        file_tab = QWidget(); fl = QHBoxLayout(file_tab)
        self.file_edit = QLineEdit()
        self.file_btn = QPushButton(); self._add_tr(self.file_btn, "select_file")
        self.file_btn.clicked.connect(self._select_file)
        self.file_edit.setAcceptDrops(False)
        fl.addWidget(self.file_edit, 1); fl.addWidget(self.file_btn)
        self.input_tabs.addTab(file_tab, "")

        hl_tab = QWidget(); hll = QVBoxLayout(hl_tab)
        self.hash_line_edit = QLineEdit(); hll.addWidget(self.hash_line_edit)
        self.input_tabs.addTab(hl_tab, "")

        h_tab = QWidget(); hl2 = QVBoxLayout(h_tab)
        self.hash_edit = QLineEdit(); hl2.addWidget(self.hash_edit)
        self.input_tabs.addTab(h_tab, "")

        pot_tab = QWidget(); potl = QVBoxLayout(pot_tab)
        self.potfile_refresh_btn = QPushButton()
        self._add_tr(self.potfile_refresh_btn, "potfile_refresh")
        self.potfile_refresh_btn.clicked.connect(self._refresh_potfile)
        self.potfile_edit = QTextEdit(); self.potfile_edit.setReadOnly(True)
        self.potfile_edit.setMaximumHeight(120)
        potl.addWidget(self.potfile_refresh_btn)
        potl.addWidget(self.potfile_edit, 1)
        self.input_tabs.addTab(pot_tab, "")

        batch_tab = QWidget(); bl = QVBoxLayout(batch_tab)
        bf_row = QHBoxLayout()
        self.batch_folder_edit = QLineEdit()
        self.batch_select_btn = QPushButton()
        self._add_tr(self.batch_select_btn, "batch_select")
        self.batch_select_btn.clicked.connect(self._select_batch_folder)
        bf_row.addWidget(self.batch_folder_edit, 1)
        bf_row.addWidget(self.batch_select_btn)
        bl.addLayout(bf_row)
        self.batch_recursive_check = QCheckBox()
        self._add_tr(self.batch_recursive_check, "batch_recursive")
        bl.addWidget(self.batch_recursive_check)
        self.batch_start_btn = QPushButton()
        self._add_tr(self.batch_start_btn, "batch_start")
        self.batch_start_btn.clicked.connect(self._start_batch)
        bl.addWidget(self.batch_start_btn)
        bl.addStretch()
        self.input_tabs.addTab(batch_tab, "")

        ig.addWidget(self.input_tabs)
        left_layout.addWidget(self.input_group)

        self.options_group = QGroupBox()
        self._add_tr(self.options_group, "options_group", "setTitle")
        form = QFormLayout(self.options_group)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        self.mode_edit = QLineEdit()
        self._form_row(form, "mode_label", self.mode_edit)

        self.attack_combo = QComboBox()
        self.attack_combo.addItems(["0", "3", "6", "7"])
        self.attack_combo.setCurrentIndex(1)
        self.attack_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.attack_combo.setMinimumContentsLength(12)
        self.attack_combo.currentTextChanged.connect(lambda text: self.attack_combo.setToolTip(text))
        self.attack_combo.setToolTip(self.attack_combo.currentText())
        self.attack_combo.currentIndexChanged.connect(self._update_mask_state)
        self._form_row(form, "attack_label", self.attack_combo)

        self.charset1_edit = QLineEdit("?l?d")
        self._form_row(form, "charset1_label", self.charset1_edit)

        inc_row = QHBoxLayout()
        self.increment_check = QCheckBox()
        self._add_tr(self.increment_check, "increment_label")
        self.increment_check.setChecked(True)
        self.increment_check.stateChanged.connect(self._update_mask_state)
        inc_row.addWidget(self.increment_check); inc_row.addStretch()
        form.addRow(self._wrap(inc_row))

        self.mask_edit = QLineEdit("?1?1?1?1?1?1")
        self._form_row(form, "mask_label", self.mask_edit)

        len_row = QHBoxLayout()
        min_lbl = QLabel(); self._add_tr(min_lbl, "min_len_label")
        max_lbl = QLabel(); self._add_tr(max_lbl, "max_len_label")
        self.min_len_spin = QSpinBox(); self.min_len_spin.setRange(1, 256); self.min_len_spin.setValue(1)
        self.max_len_spin = QSpinBox(); self.max_len_spin.setRange(1, 256); self.max_len_spin.setValue(6)
        self.max_len_spin.valueChanged.connect(self._on_max_len_changed)
        len_row.addWidget(min_lbl); len_row.addWidget(self.min_len_spin)
        len_row.addWidget(max_lbl); len_row.addWidget(self.max_len_spin)
        len_row.addStretch()
        form.addRow(self._wrap(len_row))

        wl_row = QHBoxLayout()
        self.wordlist_edit = QLineEdit(str(BASE_DIR / "dictionary" / "rockyou.txt"))
        self.wordlist_browse_btn = QPushButton()
        self._add_tr(self.wordlist_browse_btn, "browse")
        self.wordlist_browse_btn.clicked.connect(self._select_wordlist)
        wl_row.addWidget(self.wordlist_edit, 1)
        wl_row.addWidget(self.wordlist_browse_btn)
        wl_label = QLabel(); self._add_tr(wl_label, "wordlist_label")
        form.addRow(wl_label, self._wrap(wl_row))

        self.shell_combo = QComboBox()
        self.shell_combo.addItems(["powershell", "cmd", "powershell-stop"])
        self.shell_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.shell_combo.setMinimumContentsLength(12)
        self.shell_combo.currentTextChanged.connect(lambda text: self.shell_combo.setToolTip(text))
        self.shell_combo.setToolTip(self.shell_combo.currentText())
        self._form_row(form, "shell_label", self.shell_combo)

        dev_row = QHBoxLayout()
        self.device_combo = QComboBox()
        self.device_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.device_combo.setMinimumContentsLength(12)
        self.device_combo.currentTextChanged.connect(lambda text: self.device_combo.setToolTip(text))
        self.refresh_dev_btn = QPushButton()
        self._add_tr(self.refresh_dev_btn, "refresh_devices")
        self.refresh_dev_btn.clicked.connect(self._refresh_devices)
        dev_row.addWidget(self.device_combo, 1); dev_row.addWidget(self.refresh_dev_btn)
        form.addRow("Device (-d)", self._wrap(dev_row))

        hc_row = QHBoxLayout()
        self.hashcat_edit = QLineEdit()
        self.hashcat_browse_btn = QPushButton()
        self._add_tr(self.hashcat_browse_btn, "browse")
        self.hashcat_browse_btn.clicked.connect(self._select_hashcat)
        hc_row.addWidget(self.hashcat_edit, 1)
        hc_row.addWidget(self.hashcat_browse_btn)
        hc_label = QLabel(); self._add_tr(hc_label, "hashcat_label")
        form.addRow(hc_label, self._wrap(hc_row))

        hd_row = QHBoxLayout()
        self.hash_dir_edit = QLineEdit()
        self.hash_dir_browse_btn = QPushButton()
        self._add_tr(self.hash_dir_browse_btn, "browse")
        self.hash_dir_browse_btn.clicked.connect(self._select_hash_dir)
        hd_row.addWidget(self.hash_dir_edit, 1)
        hd_row.addWidget(self.hash_dir_browse_btn)
        hd_label = QLabel(); self._add_tr(hd_label, "hash_dir_label")
        form.addRow(hd_label, self._wrap(hd_row))

        left_layout.addWidget(self.options_group)

        actions = QGridLayout()
        self.gen_btn = QPushButton(); self._add_tr(self.gen_btn, "generate")
        self.gen_btn.clicked.connect(self._generate)
        self.show_cache_btn = QPushButton(); self._add_tr(self.show_cache_btn, "show_cache")
        self.show_cache_btn.clicked.connect(self._show_cache)
        self.clear_cache_btn = QPushButton(); self._add_tr(self.clear_cache_btn, "clear_cache")
        self.clear_cache_btn.clicked.connect(self._clear_cache)
        self.run_btn = QPushButton(); self._add_tr(self.run_btn, "run")
        self.run_btn.clicked.connect(self._execute_command)
        self.stop_btn = QPushButton(); self._add_tr(self.stop_btn, "stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_command)
        actions.addWidget(self.gen_btn, 0, 0)
        actions.addWidget(self.show_cache_btn, 0, 1)
        actions.addWidget(self.clear_cache_btn, 1, 0)
        actions.addWidget(self.run_btn, 1, 1)
        actions.addWidget(self.stop_btn, 2, 0, 1, 2)
        actions.setColumnStretch(0, 1)
        actions.setColumnStretch(1, 1)
        left_layout.addLayout(actions)
        left_layout.addStretch()

        left_scroll = QScrollArea()
        left_scroll.setWidgetResizable(True)
        left_scroll.setWidget(left_widget)
        left_scroll.setMinimumWidth(600)
        left_scroll.setFrameShape(QFrame.Shape.NoFrame)

        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)
        right_layout.setContentsMargins(0, 0, 0, 0)
        self.output = QTextEdit(); self.output.setReadOnly(True)
        right_layout.addWidget(self.output, 1)
        self.copy_btn = QPushButton(); self._add_tr(self.copy_btn, "copy")
        self.copy_btn.clicked.connect(self._copy)
        right_layout.addWidget(self.copy_btn)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left_scroll)
        splitter.addWidget(right_widget)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setChildrenCollapsible(False)
        splitter.setSizes([600, 720])

        outer.addWidget(splitter)
        self.resize(1320, 820)

    def _form_row(self, form, label_key, widget):
        label = QLabel(); self._add_tr(label, label_key)
        form.addRow(label, widget)

    def _attack_value(self):
        data = self.attack_combo.currentData()
        return data if data is not None else "3"

    def _increment_enabled_for_current(self):
        return self._attack_value() in MASK_ATTACK_MODES and self.increment_check.isChecked()

    def _on_max_len_changed(self):
        if self._increment_enabled_for_current():
            self.mask_edit.setText("?1" * self.max_len_spin.value())

    def _update_mask_state(self):
        is_mask_attack = self._attack_value() in MASK_ATTACK_MODES
        inc_checked = self.increment_check.isChecked()
        self.increment_check.setEnabled(is_mask_attack)
        if is_mask_attack and inc_checked:
            self.mask_edit.setText("?1" * self.max_len_spin.value())
            self.mask_edit.setEnabled(False)
            self.min_len_spin.setEnabled(True); self.max_len_spin.setEnabled(True)
        else:
            self.mask_edit.setEnabled(True)
            self.min_len_spin.setEnabled(False); self.max_len_spin.setEnabled(False)

    def _load_settings(self):
        s = self.settings
        self.hashcat_edit.setText(s.value("hashcat_path", "", type=str))
        v = s.value("hashcat_version", None)
        if v:
            try:
                self.hashcat_version = tuple(int(x) for x in v)
            except Exception:
                pass
        self.hash_dir_edit.setText(s.value("hash_dir", "", type=str))
        wl = s.value("wordlist", "", type=str)
        if wl:
            self.wordlist_edit.setText(wl)
        self.charset1_edit.setText(s.value("charset", "?l?d", type=str))
        self.mask_edit.setText(s.value("mask", "?1?1?1?1?1?1", type=str))
        self.min_len_spin.setValue(s.value("min_len", 1, type=int))
        self.max_len_spin.setValue(s.value("max_len", 6, type=int))
        self.increment_check.setChecked(s.value("increment", True, type=bool))
        self.attack_combo.setCurrentIndex(s.value("attack", 1, type=int))
        shell = s.value("shell", "powershell", type=str)
        idx = self.shell_combo.findText(shell)
        if idx >= 0:
            self.shell_combo.setCurrentIndex(idx)

    def _save_settings(self):
        s = self.settings
        s.setValue("hashcat_path", self.hashcat_edit.text().strip())
        s.setValue("hash_dir", self.hash_dir_edit.text().strip())
        s.setValue("charset", self.charset1_edit.text().strip())
        s.setValue("mask", self.mask_edit.text().strip())
        s.setValue("min_len", self.min_len_spin.value())
        s.setValue("max_len", self.max_len_spin.value())
        s.setValue("increment", self.increment_check.isChecked())
        s.setValue("attack", self.attack_combo.currentIndex())
        s.setValue("shell", self.shell_combo.currentText())
        s.setValue("wordlist", self.wordlist_edit.text().strip())
        dev = self._current_device()
        if dev is not None:
            s.setValue("device", dev)

    def _retranslate(self):
        self.setWindowTitle(t(self.lang, "title"))
        self.input_tabs.setTabText(0, t(self.lang, "tab_file"))
        self.input_tabs.setTabText(1, t(self.lang, "tab_hash_line"))
        self.input_tabs.setTabText(2, t(self.lang, "tab_hash"))
        self.input_tabs.setTabText(3, t(self.lang, "tab_potfile"))
        self.input_tabs.setTabText(4, t(self.lang, "tab_batch"))
        for w, key, setter in self._trs:
            if setter == "setTitle":
                w.setTitle(t(self.lang, key))
            else:
                w.setText(t(self.lang, key))
        self._update_attack_modes()
        self.file_edit.setPlaceholderText(t(self.lang, "file_path_placeholder"))
        self.hash_line_edit.setPlaceholderText(t(self.lang, "hash_line_placeholder"))
        self.hash_edit.setPlaceholderText(t(self.lang, "hash_placeholder"))
        self.mode_edit.setPlaceholderText(t(self.lang, "mode_placeholder"))
        self.charset1_edit.setPlaceholderText(t(self.lang, "charset_placeholder"))
        self.charset1_edit.setToolTip(t(self.lang, "charset_tooltip"))
        self.mask_edit.setPlaceholderText(t(self.lang, "mask_placeholder"))
        self.hashcat_edit.setPlaceholderText("hashcat")
        self.hash_dir_edit.setPlaceholderText(t(self.lang, "hash_dir_placeholder"))
        self.batch_folder_edit.setPlaceholderText(t(self.lang, "batch_folder_placeholder"))
        self.hash_dir_edit.setToolTip(t(self.lang, "hash_dir_tooltip"))

    def _on_lang_changed(self, idx):
        self.lang = ["ja", "en", "zh"][idx]
        self.settings.setValue("lang", self.lang)
        self._retranslate()

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event):
        urls = event.mimeData().urls()
        if not urls:
            return
        path = urls[0].toLocalFile()
        if not path:
            return
        self.input_tabs.setCurrentIndex(0)
        self.file_edit.setText(path)
        event.acceptProposedAction()

    def _refresh_potfile(self):
        hc = self.hashcat_edit.text().strip()
        if not hc:
            self.potfile_edit.setPlainText(t(self.lang, "device_no_hashcat"))
            return
        if any(s in hc for s in ("/", "\\", ":")):
            base = Path(hc).parent
        else:
            base = Path(".")
        potfile = base / "hashcat.potfile"
        if not potfile.exists():
            self.potfile_edit.setPlainText(f"(not found: {potfile})")
            return

        hash_map = {}
        search_dirs = []
        hd = self.hash_dir_edit.text().strip()
        if hd:
            search_dirs.append(Path(hd))
        search_dirs.append(base / "hashtxt")
        for d in search_dirs:
            try:
                if d.exists() and d.is_dir():
                    for f in d.rglob("*.txt"):
                        try:
                            for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
                                ln = ln.strip()
                                if not ln:
                                    continue
                                mm = re.match(r'^(.+?):(\$.*)$', ln)
                                if mm:
                                    hash_map[mm.group(2)] = mm.group(1)
                        except Exception:
                            pass
            except Exception:
                pass

        try:
            content = potfile.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            self.potfile_edit.setPlainText(f"(error: {e})")
            return

        out_lines = []
        for ln in content.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            mm = re.match(r'^(\$[^:]+):(.*)$', ln)
            if not mm:
                out_lines.append(ln)
                continue
            h, pw = mm.group(1), mm.group(2)
            name = hash_map.get(h)
            if not name:
                name = h[:24] + ("..." if len(h) > 24 else "")
            out_lines.append(f"{name} : {pw}")
        self.potfile_edit.setPlainText(chr(10).join(out_lines))


    def _select_hash_dir(self):
        start_dir = self.hash_dir_edit.text().strip() or self.settings.value("hash_dir_last", "", type=str)
        path = QFileDialog.getExistingDirectory(self, t(self.lang, "hash_dir_label"), start_dir)
        if path:
            self.hash_dir_edit.setText(path)
            self.settings.setValue("hash_dir_last", path)
            self._save_settings()

    def _select_batch_folder(self):
        start_dir = self.batch_folder_edit.text().strip() or self.settings.value("batch_dir_last", "", type=str)
        path = QFileDialog.getExistingDirectory(self, t(self.lang, "batch_folder_label"), start_dir)
        if path:
            self.batch_folder_edit.setText(path)
            self.settings.setValue("batch_dir_last", path)

    def _start_batch(self):
        folder = self.batch_folder_edit.text().strip()
        if not folder:
            QMessageBox.warning(self, t(self.lang, "title"), t(self.lang, "batch_no_folder"))
            return
        self._save_settings()
        args = ["--batch-dir", folder]
        if self.batch_recursive_check.isChecked():
            args.append("--batch-recursive")
        hc = self.hashcat_edit.text().strip()
        if hc:
            args += ["--hashcat", hc]
        hd = self.hash_dir_edit.text().strip()
        if hd:
            args += ["--hash-dir", hd]
        args += ["--shell", self.shell_combo.currentText()]
        self._run(args, insert_increment=False, stream=True)

    def _select_file(self):
        path, _ = QFileDialog.getOpenFileName(self, t(self.lang, "select_file"))
        if path:
            self.file_edit.setText(path)

    def _select_hashcat(self):
        start_dir = self.settings.value("hashcat_dir", "", type=str)
        path, _ = QFileDialog.getOpenFileName(
            self, t(self.lang, "browse"),
            start_dir,
            "Executable (*.exe);;All files (*)",
        )
        if not path:
            return
        self.settings.setValue("hashcat_dir", str(Path(path).parent))
        self.hashcat_edit.setText(path)
        self._save_settings()
        self._refresh_devices()

    def _select_wordlist(self):
        start_dir = self.settings.value("wordlist_dir", "", type=str)
        if not start_dir:
            start_dir = str(BASE_DIR / "dictionary")
        path, _ = QFileDialog.getOpenFileName(
            self, t(self.lang, "browse"),
            start_dir,
            "Wordlists (*.txt *.lst *.dic);;All files (*)",
        )
        if not path:
            return
        self.settings.setValue("wordlist_dir", str(Path(path).parent))
        self.wordlist_edit.setText(path)
        self._save_settings()

    # ---------- Device ----------

    def _current_device(self):
        data = self.device_combo.currentData()
        if data is not None:
            return data
        return self.settings.value("device", None, type=int)

    def _refresh_version(self):
        hc = self.hashcat_edit.text().strip()
        if not hc:
            return
        self._version_detector = VersionDetector(hc)
        self._version_detector.result.connect(self._on_version_detected)
        self._version_detector.start()

    def _on_version_detected(self, ver):
        if ver == (0, 0, 0):
            return
        self.hashcat_version = ver
        self.settings.setValue("hashcat_version", list(ver))
        self._update_attack_modes()

    def _refresh_devices(self):
        hc = self.hashcat_edit.text().strip()
        if not hc:
            self.device_combo.clear()
            self.device_combo.addItem(t(self.lang, "device_no_hashcat"), None)
            return
        self.device_combo.clear()
        self.device_combo.addItem(t(self.lang, "detecting"), None)
        self.refresh_dev_btn.setEnabled(False)
        self._detector = DeviceDetector(hc)
        self._detector.result.connect(self._on_devices_detected)
        self._detector.error.connect(self._on_device_error)
        self._detector.finished.connect(lambda: self.refresh_dev_btn.setEnabled(True))
        self._detector.start()
        self._refresh_version()

    def _on_devices_detected(self, devices):
        self.device_combo.clear()
        if not devices:
            self.device_combo.addItem(t(self.lang, "device_none"), None)
            return
        for dev_id, label in devices:
            self.device_combo.addItem(label, dev_id)
        saved = self.settings.value("device", None, type=int)
        idx = self.device_combo.findData(saved) if saved is not None else -1
        if idx >= 0:
            self.device_combo.setCurrentIndex(idx)
        else:
            self.device_combo.setCurrentIndex(0)

    def _on_device_error(self, msg):
        self.device_combo.clear()
        self.device_combo.addItem(f"{t(self.lang, 'device_detect_failed')}: {msg}", None)

    # ---------- Command build ----------

    def _update_attack_modes(self):
        ver = self.hashcat_version or (0, 0, 0)
        modes = sorted(
            ((val, key) for val, key, min_ver in ATTACK_MODES if ver >= min_ver),
            key=lambda m: int(m[0]),
        )

        current = self.attack_combo.currentData()
        self.attack_combo.blockSignals(True)
        self.attack_combo.clear()
        for val, key in modes:
            self.attack_combo.addItem(t(self.lang, key), val)
        self.attack_combo.blockSignals(False)

        idx = self.attack_combo.findData(current) if current is not None else -1
        if idx >= 0:
            self.attack_combo.setCurrentIndex(idx)
        else:
            idx3 = self.attack_combo.findData("3")
            if idx3 >= 0:
                self.attack_combo.setCurrentIndex(idx3)
        self._update_mask_state()

    def _common_args(self):
        return build_common_args(
            mode=self.mode_edit.text(),
            attack=self._attack_value(),
            charset1=self.charset1_edit.text(),
            increment_enabled=self.increment_check.isChecked(),
            max_len=self.max_len_spin.value(),
            mask=self.mask_edit.text(),
            wordlist=self.wordlist_edit.text(),
            shell=self.shell_combo.currentText(),
            device=self._current_device(),
            hashcat_path=self.hashcat_edit.text(),
            hash_dir=self.hash_dir_edit.text(),
        )

    def _generate(self):
        self._save_settings()
        idx = self.input_tabs.currentIndex()
        args = self._common_args()
        if idx == 0:
            path = self.file_edit.text().strip()
            if not path: return self._warn_no_input()
            args = [path] + args
        elif idx == 1:
            line = self.hash_line_edit.text().strip()
            if not line: return self._warn_no_input()
            args = ["--hash-line", line] + args
        else:
            h = self.hash_edit.text().strip()
            if not h: return self._warn_no_input()
            args = ["--hash", h] + args
        args.append("--only-command")
        self._run(args, insert_increment=self._increment_enabled_for_current())

    def _warn_no_input(self):
        QMessageBox.warning(self, t(self.lang, "title"), t(self.lang, "no_input"))

    def _show_cache(self):
        self._run(self._common_args() + ["--show-cache"], insert_increment=False)

    def _clear_cache(self):
        self._run(self._common_args() + ["--clear-cache"], insert_increment=False)

    def _run(self, args, insert_increment=False, stream=False):
        self.output.setPlainText(t(self.lang, "running"))
        self._pending_increment = insert_increment
        self._streaming = stream
        self.worker = Worker(args, self.lang, stream=stream)
        if stream:
            self.worker.chunk.connect(self._on_chunk)
        self.worker.result.connect(self._on_done)
        self.worker.start()

    def _on_chunk(self, text):
        self.output.moveCursor(QTextCursor.MoveOperation.End)
        self.output.insertPlainText(text)

    def _on_done(self, stdout, stderr):
        if getattr(self, "_streaming", False):
            self.output.append(t(self.lang, "run_done"))
            return
        if stderr.strip():
            self.output.setPlainText(f"[{t(self.lang, 'error')}]" + chr(10) + stderr)
            return
        cmd = stdout.strip()
        if self._pending_increment:
            min_len = self.min_len_spin.value()
            max_len = self.max_len_spin.value()
            if min_len > max_len:
                min_len = max_len
            if min_len < max_len:
                inc = f"--increment --increment-min {min_len} --increment-max {max_len}"
                # Matches "-a 3", "-a 6" or "-a 7" (word boundary so "-a 3"
                # doesn't also match inside e.g. "-a 30", if that ever existed).
                pattern = r"-a (?:" + "|".join(re.escape(m) for m in MASK_ATTACK_MODES) + r")\b"
                cmd = re.sub(pattern, lambda mo: f"{inc} {mo.group(0)}", cmd, count=1)
        self.output.setPlainText(cmd or t(self.lang, "done"))

    def _execute_command(self):
        cmd = self.output.toPlainText().strip()
        if not cmd:
            QMessageBox.warning(self, t(self.lang, "title"), t(self.lang, "run_no_cmd"))
            return
        shell = self.shell_combo.currentText()
        if shell == "cmd":
            program = "cmd.exe"
            arguments = ["/c", cmd]
        else:
            if shell == "powershell-stop":
                cmd = cmd.replace(" --% ", " ")
            program = "powershell.exe"
            arguments = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd]
        self.process = QProcess(self)
        self.process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.process.readyReadStandardOutput.connect(self._on_process_output)
        self.process.finished.connect(self._on_process_finished)
        self.output.clear()
        self.output.append(t(self.lang, "run_running"))
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.process.start(program, arguments)

    def _stop_command(self):
        if self.process and self.process.state() != QProcess.ProcessState.NotRunning:
            self.process.write(bytes([113, 10]))
            self.stop_btn.setEnabled(False)

    def _on_process_output(self):
        if not self.process:
            return
        data = bytes(self.process.readAllStandardOutput()).decode("utf-8", errors="replace")
        if data:
            self.output.moveCursor(QTextCursor.MoveOperation.End)
            self.output.insertPlainText(data)

    def _on_process_finished(self, code, status):
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        if code == 0:
            self.output.append(t(self.lang, "run_done"))
        else:
            self.output.append(t(self.lang, "run_failed") + f" (exit {code})")

    def _copy(self):
        QApplication.clipboard().setText(self.output.toPlainText())


def main():
    app = QApplication(sys.argv)
    win = MainWindow(); win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
