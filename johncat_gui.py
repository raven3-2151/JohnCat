import sys, subprocess, re
from pathlib import Path

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QFormLayout,
    QPushButton, QLabel, QLineEdit, QTextEdit, QComboBox, QFileDialog,
    QGroupBox, QSpinBox, QTabWidget, QMessageBox, QCheckBox,
)
from PyQt6.QtCore import QSettings, QThread, pyqtSignal

from i18n import t

BASE_DIR = Path(__file__).resolve().parent
CMD_SCRIPT = BASE_DIR / "johncat_cmd.py"


class Worker(QThread):
    result = pyqtSignal(str, str)

    def __init__(self, args, lang="en"):
        super().__init__()
        self.args = args
        self.lang = lang

    def run(self):
        import io, os, sys, contextlib
        os.environ["JOHNCAT_LANG"] = self.lang
        os.environ["PYTHONUTF8"] = "1"

        # johncat_cmd をインポート（PyInstaller が自動収集する）
        import johncat_cmd

        # sys.argv を差し替えて main() を呼ぶ
        old_argv = sys.argv[:]
        sys.argv = ["johncat_cmd.py", *self.args]

        stdout = io.StringIO()
        stderr = io.StringIO()
        exit_code = 0
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                try:
                    exit_code = johncat_cmd.main()
                except SystemExit as e:
                    exit_code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except Exception as e:
            stderr.write(str(e))
            exit_code = 1
        finally:
            sys.argv = old_argv

        self.result.emit(stdout.getvalue(), stderr.getvalue())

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
        self.settings = QSettings("JohnCat", "JohnCatGUI")
        self.lang = self.settings.value("lang", "ja", type=str)
        self._trs = []
        self._pending_increment = False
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
        root = QVBoxLayout(central)

        top = QHBoxLayout()
        self.lang_label = QLabel(); self._add_tr(self.lang_label, "language")
        self.lang_combo = QComboBox()
        self.lang_combo.addItems(["日本語", "English", "中文"])
        self.lang_combo.setCurrentIndex({"ja": 0, "en": 1, "zh": 2}.get(self.lang, 0))
        self.lang_combo.currentIndexChanged.connect(self._on_lang_changed)
        top.addWidget(self.lang_label); top.addWidget(self.lang_combo); top.addStretch()
        root.addLayout(top)

        self.input_group = QGroupBox()
        self._add_tr(self.input_group, "input_group", "setTitle")
        ig = QVBoxLayout(self.input_group)
        self.input_tabs = QTabWidget()

        file_tab = QWidget(); fl = QHBoxLayout(file_tab)
        self.file_edit = QLineEdit()
        self.file_btn = QPushButton(); self._add_tr(self.file_btn, "select_file")
        self.file_btn.clicked.connect(self._select_file)
        fl.addWidget(self.file_edit, 1); fl.addWidget(self.file_btn)
        self.input_tabs.addTab(file_tab, "")

        hl_tab = QWidget(); hll = QVBoxLayout(hl_tab)
        self.hash_line_edit = QLineEdit(); hll.addWidget(self.hash_line_edit)
        self.input_tabs.addTab(hl_tab, "")

        h_tab = QWidget(); hl2 = QVBoxLayout(h_tab)
        self.hash_edit = QLineEdit(); hl2.addWidget(self.hash_edit)
        self.input_tabs.addTab(h_tab, "")

        ig.addWidget(self.input_tabs)
        root.addWidget(self.input_group)

        self.options_group = QGroupBox()
        self._add_tr(self.options_group, "options_group", "setTitle")
        form = QFormLayout(self.options_group)

        self.mode_edit = QLineEdit()
        self._form_row(form, "mode_label", self.mode_edit)

        self.attack_combo = QComboBox()
        self.attack_combo.addItems(["0", "3", "6", "7"])
        self.attack_combo.setCurrentIndex(1)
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
        self._form_row(form, "shell_label", self.shell_combo)

        # デバイス：コンボ＋更新ボタン
        dev_row = QHBoxLayout()
        self.device_combo = QComboBox()
        self.device_combo.setMinimumWidth(360)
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

        root.addWidget(self.options_group)

        actions = QHBoxLayout()
        self.gen_btn = QPushButton(); self._add_tr(self.gen_btn, "generate")
        self.gen_btn.clicked.connect(self._generate)
        self.show_cache_btn = QPushButton(); self._add_tr(self.show_cache_btn, "show_cache")
        self.show_cache_btn.clicked.connect(self._show_cache)
        self.clear_cache_btn = QPushButton(); self._add_tr(self.clear_cache_btn, "clear_cache")
        self.clear_cache_btn.clicked.connect(self._clear_cache)
        actions.addWidget(self.gen_btn); actions.addWidget(self.show_cache_btn); actions.addWidget(self.clear_cache_btn)
        actions.addStretch()
        root.addLayout(actions)

        self.output = QTextEdit(); self.output.setReadOnly(True)
        root.addWidget(self.output, 1)
        self.copy_btn = QPushButton(); self._add_tr(self.copy_btn, "copy")
        self.copy_btn.clicked.connect(self._copy)
        root.addWidget(self.copy_btn)

        self.resize(960, 880)

    def _form_row(self, form, label_key, widget):
        label = QLabel(); self._add_tr(label, label_key)
        form.addRow(label, widget)

    def _attack_value(self):
        return ["0", "3", "6", "7"][self.attack_combo.currentIndex()]

    def _increment_enabled_for_current(self):
        return self.attack_combo.currentIndex() == 1 and self.increment_check.isChecked()

    def _on_max_len_changed(self):
        if self._increment_enabled_for_current():
            self.mask_edit.setText("?1" * self.max_len_spin.value())

    def _update_mask_state(self):
        is_attack_3 = self.attack_combo.currentIndex() == 1
        inc_checked = self.increment_check.isChecked()
        self.increment_check.setEnabled(is_attack_3)
        if is_attack_3 and inc_checked:
            self.mask_edit.setText("?1" * self.max_len_spin.value())
            self.mask_edit.setEnabled(False)
            self.min_len_spin.setEnabled(True); self.max_len_spin.setEnabled(True)
        else:
            self.mask_edit.setEnabled(True)
            self.min_len_spin.setEnabled(False); self.max_len_spin.setEnabled(False)

    def _load_settings(self):
        s = self.settings
        self.hashcat_edit.setText(s.value("hashcat_path", "", type=str))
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
        for w, key, setter in self._trs:
            if setter == "setTitle":
                w.setTitle(t(self.lang, key))
            else:
                w.setText(t(self.lang, key))
        self.attack_combo.setItemText(0, t(self.lang, "attack_0"))
        self.attack_combo.setItemText(1, t(self.lang, "attack_3"))
        self.attack_combo.setItemText(2, t(self.lang, "attack_6"))
        self.attack_combo.setItemText(3, t(self.lang, "attack_7"))
        self.file_edit.setPlaceholderText(t(self.lang, "file_path_placeholder"))
        self.hash_line_edit.setPlaceholderText(t(self.lang, "hash_line_placeholder"))
        self.hash_edit.setPlaceholderText(t(self.lang, "hash_placeholder"))
        self.mode_edit.setPlaceholderText(t(self.lang, "mode_placeholder"))
        self.charset1_edit.setPlaceholderText(t(self.lang, "charset_placeholder"))
        self.charset1_edit.setToolTip(t(self.lang, "charset_tooltip"))
        self.mask_edit.setPlaceholderText(t(self.lang, "mask_placeholder"))
        self.hashcat_edit.setPlaceholderText("hashcat")

    def _on_lang_changed(self, idx):
        self.lang = ["ja", "en", "zh"][idx]
        self.settings.setValue("lang", self.lang)
        self._retranslate()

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

    def _common_args(self):
        args = []
        mode = self.mode_edit.text().strip()
        if mode:
            args += ["-m", mode]
        attack = self._attack_value()
        args += ["-a", attack]

        if attack in ("3", "6", "7"):
            cs1 = self.charset1_edit.text().strip()
            if cs1:
                args += ["-1", cs1]
            if attack == "3" and self.increment_check.isChecked():
                mask = "?1" * self.max_len_spin.value()
            else:
                mask = self.mask_edit.text().strip()
            if mask:
                args += ["--mask", mask]

        if attack in ("0", "6", "7"):
            wl = self.wordlist_edit.text().strip()
            if wl:
                args += ["--wordlist", wl]

        args += ["--shell", self.shell_combo.currentText()]
        dev = self._current_device()
        if dev is not None:
            args += ["-d", str(dev)]
        hc = self.hashcat_edit.text().strip()
        if hc:
            args += ["--hashcat", hc]
        return args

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

    def _run(self, args, insert_increment=False):
        self.output.setPlainText(t(self.lang, "running"))
        self._pending_increment = insert_increment
        self.worker = Worker(args, self.lang)
        self.worker.result.connect(self._on_done)
        self.worker.start()

    def _on_done(self, stdout, stderr):
        if stderr.strip():
            self.output.setPlainText(f"[{t(self.lang, 'error')}]\n{stderr}")
            return
        cmd = stdout.strip()
        if self._pending_increment:
            min_len = self.min_len_spin.value()
            max_len = self.max_len_spin.value()
            if min_len > max_len:
                min_len = max_len
            if min_len < max_len:
                inc = f"--increment --increment-min {min_len} --increment-max {max_len}"
                cmd = cmd.replace("-a 3", f"{inc} -a 3", 1)
        self.output.setPlainText(cmd or t(self.lang, "done"))

    def _copy(self):
        QApplication.clipboard().setText(self.output.toPlainText())


def main():
    app = QApplication(sys.argv)
    win = MainWindow(); win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
