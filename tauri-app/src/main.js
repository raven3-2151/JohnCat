import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Bolt,
  Clipboard,
  Database,
  Eraser,
  FileInput,
  FileText,
  FolderOpen,
  HelpCircle,
  Info,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  Save,
  Search,
  Settings,
  ShieldCheck,
  TerminalSquare,
  XCircle,
  createIcons
} from "lucide";
import "./styles.css";

const icons = {
  Bolt,
  Clipboard,
  Database,
  Eraser,
  FileInput,
  FileText,
  FolderOpen,
  HelpCircle,
  Info,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  Save,
  Search,
  Settings,
  ShieldCheck,
  TerminalSquare,
  XCircle
};

const state = {
  app: null,
  selectedFilePath: "",
  selectedTab: "command",
  charsetCount: 1,
  inputMode: "file",
  autoDetectTimer: null,
  autoDetectRequestId: 0,
  lastDetectedResult: null,
  last: {
    hash: "",
    rawOutput: "",
    command: "",
    cache: "",
    devices: "",
    catalog: "",
    modeText: "-"
  }
};

const app = document.querySelector("#app");

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

const PLACEHOLDERS = [
  { token: "?l", chars: "abcdefghijklmnopqrstuvwxyz", detail: "26个小写英文字母" },
  { token: "?u", chars: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", detail: "26个大写英文字母" },
  { token: "?d", chars: "0123456789", detail: "10个阿拉伯数字" },
  { token: "?s", chars: "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", detail: "键盘上常见的特殊符号和标点" },
  { token: "?a", chars: "?l?u?d?s", detail: "以上四者的合集，即所有可打印的 ASCII 字符" },
  { token: "?b", chars: "0x00 - 0xff", detail: "0到255的所有二进制字节，通常用于破解二进制文件" },
  { token: "?h", chars: "0123456789abcdef", detail: "小写的十六进制字符，常用于破解哈希值、MAC地址等" },
  { token: "?H", chars: "0123456789ABCDEF", detail: "大写的十六进制字符" }
];

const COMMON_INPUT_EXTENSIONS = [
  "doc", "docx", "docm", "dot", "dotx", "dotm",
  "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "xltm",
  "ppt", "pptx", "pptm", "pot", "potx", "potm", "pps", "ppsx", "ppsm",
  "pdf", "zip", "7z", "rar", "gz", "tgz", "tar", "bz2", "xz",
  "kdb", "kdbx", "pfx", "p12", "pem", "key", "ppk", "asc", "gpg", "pgp",
  "dmg", "tc", "hc", "vc", "luks", "wallet", "dat",
  "cap", "pcap", "pcapng", "hccapx", "hc22000", "hc22000j"
];

function normalizedExtensions(items) {
  return [...new Set(
    (items || [])
      .map((item) => String(item || "").trim().replace(/^\./, "").toLowerCase())
      .filter(Boolean)
  )].sort();
}

function inputFileFilters() {
  const supported = normalizedExtensions(state.app?.supported_suffixes || []);
  const common = normalizedExtensions([...COMMON_INPUT_EXTENSIONS, ...supported]);
  const filters = [];

  if (supported.length) {
    filters.push({ name: "已接入转换器", extensions: supported });
  }

  filters.push(
    { name: "常见受保护文件", extensions: common },
    { name: "所有文件", extensions: ["*"] }
  );
  return filters;
}

function placeholderRowsHtml() {
  return PLACEHOLDERS.map(
    (item) => `
      <tr>
        <td><code>${escapeHtml(item.token)}</code></td>
        <td><code>${escapeHtml(item.chars)}</code></td>
        <td>${escapeHtml(item.detail)}</td>
      </tr>
    `
  ).join("");
}

function renderShell() {
  app.innerHTML = `
    <main class="shell">
      <nav class="menu-bar" aria-label="Main menu">
        <div class="menu-item">
          <button type="button">文件</button>
          <div class="menu-panel">
            <button id="menuOpenFile" type="button"><i data-lucide="folder-open"></i><span>打开文件</span></button>
            <button id="menuClearInput" type="button"><i data-lucide="x-circle"></i><span>清空输入</span></button>
          </div>
        </div>
        <div class="menu-item">
          <button type="button">设置</button>
          <div class="menu-panel">
            <button id="menuSaveConfig" type="button"><i data-lucide="save"></i><span>保存配置</span></button>
            <button id="menuWordlistDir" type="button"><i data-lucide="folder-open"></i><span>字典目录</span></button>
            <button id="menuRefreshState" type="button"><i data-lucide="refresh-cw"></i><span>刷新环境</span></button>
          </div>
        </div>
        <div class="menu-item">
          <button type="button">工具</button>
          <div class="menu-panel">
            <button id="menuDevices" type="button"><i data-lucide="search"></i><span>查看设备</span></button>
            <button id="menuShowCache" type="button"><i data-lucide="database"></i><span>查看缓存</span></button>
            <button id="menuClearCache" type="button"><i data-lucide="eraser"></i><span>清除缓存</span></button>
            <button id="menuCatalog" type="button"><i data-lucide="file-text"></i><span>转换目录</span></button>
          </div>
        </div>
        <div class="menu-item">
          <button type="button">帮助</button>
          <div class="menu-panel">
            <button id="menuAbout" type="button"><i data-lucide="info"></i><span>关于 JohnCat</span></button>
          </div>
        </div>
      </nav>

      <header class="topbar">
        <div class="brand">
          <img src="/assets/johncat-logo.svg" alt="" />
          <div>
            <h1>JohnCat</h1>
            <p class="brand-watermark">by Cava1i | Cava1i@163.com</p>
            <p id="configPath">读取配置中...</p>
          </div>
        </div>
        <div class="top-actions">
          <button id="refreshState" class="ghost"><i data-lucide="refresh-cw"></i><span>刷新</span></button>
          <button id="runHashcat" class="primary"><i data-lucide="play"></i><span>运行</span></button>
        </div>
      </header>

      <section class="status-strip">
        <div><span>hashcat</span><strong id="hashcatStatus">-</strong></div>
        <div><span>potfile</span><strong id="potfileStatus">-</strong></div>
        <div><span>模式</span><strong id="modeStatus">-</strong></div>
      </section>

      <section class="workspace">
        <section class="panel source-panel">
          <div class="panel-head">
            <div class="panel-head-copy">
              <h2><span class="step-badge">1</span><span>输入</span></h2>
              <p class="section-note">文件导入和直接粘贴都走同一套识别与生成流程。</p>
            </div>
            <button id="pickInputFile" class="icon-btn" title="打开文件"><i data-lucide="folder-open"></i></button>
          </div>
          <div class="segmented segmented-2 input-segmented" id="inputModes">
            <button data-input-mode="file" class="active">传入文件</button>
            <button data-input-mode="hash">直接粘贴哈希</button>
          </div>
          <div class="input-status-grid">
            <div class="status-card">
              <span>来源</span>
              <strong id="inputSourceStatus">文件 · 未选择</strong>
            </div>
            <div class="status-card">
              <span>识别</span>
              <strong id="hashDetectStatus">等待文件</strong>
            </div>
            <div class="status-card">
              <span>模式</span>
              <strong id="hashDetectMode">-</strong>
            </div>
          </div>
          <div class="input-stack">
            <section class="input-pane" data-input-panel="file">
              <div class="input-pane-head">
                <span class="input-pane-title">文件入口</span>
                <span class="input-pane-note">适合 Office、PDF、压缩包、钱包、抓包握手等受保护文件。</span>
              </div>
              <button id="openInputFile" class="file-picker" type="button">
                <i data-lucide="file-input"></i>
                <span id="selectedFileName">未选择文件</span>
              </button>
              <div id="selectedFilePath" class="path-readout">-</div>
            </section>
            <section class="input-pane" data-input-panel="hash" hidden>
              <div class="input-pane-head">
                <span class="input-pane-title">哈希入口</span>
                <span class="input-pane-note">粘贴 John 输出或 hash 文本后，前台会自动识别 hashcat 模式。</span>
              </div>
              <textarea id="hashText" spellcheck="false" placeholder="可直接粘贴 $oldoffice$、$office$、$pdf$、$7z$ 等 John / hash 文本"></textarea>
              <div id="hashDetectDetail" class="hash-detect-strip">粘贴后会自动识别 hashcat 模式和格式类型。</div>
            </section>
          </div>
          <div class="button-row input-actions">
            <button id="extractHash" class="secondary"><i data-lucide="key-round"></i><span>提取</span></button>
            <button id="generateCommand" class="primary"><i data-lucide="bolt"></i><span>生成</span></button>
          </div>
        </section>

        <section class="panel config-panel">
          <div class="panel-head">
            <div class="panel-head-copy">
              <h2><span class="step-badge">2</span><span>攻击</span></h2>
              <p class="section-note">根据识别到的模式微调字典、掩码和输出参数。</p>
            </div>
            <button id="saveConfig" class="icon-btn" title="保存配置"><i data-lucide="save"></i></button>
          </div>
          <div class="segmented" id="attackModes">
            <button data-attack="0">字典</button>
            <button data-attack="3">掩码</button>
            <button data-attack="6">字典+掩码</button>
            <button data-attack="7">掩码+字典</button>
          </div>
          <div class="grid-2">
            <div>
              <label>变体</label>
              <select id="variant">
                <option value="normal">普通自动识别</option>
                <option value="collider1">旧 Office 碰撞 #1</option>
                <option value="collider2">旧 Office 碰撞 #2</option>
                <option value="sheet-protection">Excel 工作表保护</option>
              </select>
            </div>
            <div>
              <label>Shell</label>
              <select id="shell">
                <option value="powershell">powershell</option>
                <option value="powershell-stop">powershell-stop</option>
                <option value="cmd">cmd</option>
              </select>
            </div>
          </div>
          <div class="dictionary-summary-card">
            <div class="dictionary-head">
              <div class="dictionary-copy">
                <label>字典</label>
                <p id="dictionarySummary" class="section-note">字典设置已移到独立面板，主界面只保留当前选择。</p>
              </div>
              <span id="dictionarySourceChip" class="dictionary-chip">未加载</span>
            </div>
            <div class="dictionary-summary-row">
              <div class="dictionary-current">
                <span class="dictionary-caption">当前文件</span>
                <strong id="wordlistHint" class="dictionary-current-name">未选择字典文件</strong>
                <span id="wordlistDirHint" class="dictionary-inline-meta">未设置目录时，只显示内置字典。</span>
              </div>
              <button id="openDictionaryManager" class="secondary compact" type="button">
                <i data-lucide="folder-open"></i><span>字典库</span>
              </button>
            </div>
          </div>

          <div class="charset-header">
            <label>自定义字符集</label>
            <button id="addCharset" class="icon-btn" title="添加字符集"><i data-lucide="plus"></i></button>
          </div>
          <div class="charset-fields">
            <div class="charset-row" data-charset-row="1">
              <span>-1 / ?1</span>
              <input id="charset1" spellcheck="false" />
            </div>
            <div class="charset-row" data-charset-row="2" hidden>
              <span>-2 / ?2</span>
              <input id="charset2" spellcheck="false" />
            </div>
            <div class="charset-row" data-charset-row="3" hidden>
              <span>-3 / ?3</span>
              <input id="charset3" spellcheck="false" />
            </div>
            <div class="charset-row" data-charset-row="4" hidden>
              <span>-4 / ?4</span>
              <input id="charset4" spellcheck="false" />
            </div>
          </div>
          <button id="togglePlaceholderHelp" class="ghost compact help-toggle" type="button" aria-expanded="false">
            <i data-lucide="help-circle"></i><span>占位符说明</span>
          </button>
          <div id="placeholderHelp" class="placeholder-help" hidden>
            <table>
              <thead>
                <tr>
                  <th>占位符</th>
                  <th>包含的字符</th>
                  <th>详细说明</th>
                </tr>
              </thead>
              <tbody>${placeholderRowsHtml()}</tbody>
            </table>
          </div>

          <div class="grid-2">
            <div>
              <label>掩码</label>
              <input id="mask" spellcheck="false" />
            </div>
            <div>
              <label>设备 -d</label>
              <input id="device" spellcheck="false" />
            </div>
            <div>
              <label>负载 -w</label>
              <input id="workload" spellcheck="false" />
            </div>
          </div>
        </section>

        <section class="panel runtime-panel">
          <div class="panel-head">
            <div class="panel-head-copy">
              <h2><span class="step-badge">3</span><span>环境</span></h2>
              <p class="section-note">运行前只在这里处理 hashcat 路径、缓存和输出文件。</p>
            </div>
            <button id="checkDevices" class="icon-btn" title="查看设备"><i data-lucide="search"></i></button>
          </div>
          <label>hashcat 路径或目录</label>
          <div class="field-row">
            <input id="hashcatPath" spellcheck="false" />
            <button id="pickHashcat" class="icon-btn" title="选择 hashcat 目录"><i data-lucide="folder-open"></i></button>
            <button id="pickHashcatExe" class="icon-btn" title="选择 hashcat.exe"><i data-lucide="file-input"></i></button>
            <button id="validateHashcat" class="icon-btn" title="验证 hashcat"><i data-lucide="shield-check"></i></button>
          </div>
          <label>输出文件 -o</label>
          <div class="field-row">
            <input id="outfile" spellcheck="false" />
            <button id="pickOutfile" class="icon-btn" title="选择输出文件"><i data-lucide="folder-open"></i></button>
          </div>
          <div class="button-grid">
            <button id="showCache" class="secondary"><i data-lucide="database"></i><span>查看缓存</span></button>
            <button id="clearCache" class="danger"><i data-lucide="eraser"></i><span>清除缓存</span></button>
          </div>
          <div class="notice" id="runtimeNotice">
            <i data-lucide="shield-check"></i>
            <span>配置会写入用户 AppData，不写入程序目录。</span>
          </div>
        </section>
      </section>

      <section class="output panel">
        <nav class="tabs">
          <button data-tab="command">命令</button>
          <button data-tab="hash">Hash</button>
          <button data-tab="cache">缓存</button>
          <button data-tab="devices">设备</button>
          <button data-tab="catalog">目录</button>
        </nav>
        <div class="output-actions">
          <button id="copyOutput" class="ghost compact"><i data-lucide="clipboard"></i><span>复制当前</span></button>
        </div>
        <pre id="outputText"></pre>
      </section>

      <section id="dictionaryManager" class="dictionary-manager" hidden>
        <div class="dictionary-manager-shell">
          <div class="dictionary-manager-head">
            <div class="dictionary-manager-copy">
              <h2>字典库</h2>
              <p id="dictionaryManagerSummary" class="section-note">在这里集中选择当前字典、扫描目录和查看候选列表。</p>
            </div>
            <div class="dictionary-manager-actions">
              <button id="pickWordlist" class="ghost compact" type="button"><i data-lucide="file-input"></i><span>选择文件</span></button>
              <button id="pickWordlistDir" class="ghost compact" type="button"><i data-lucide="folder-open"></i><span>选择目录</span></button>
              <button id="closeDictionaryManager" class="icon-btn" type="button" title="关闭字典库" aria-label="关闭字典库"><i data-lucide="x-circle"></i></button>
            </div>
          </div>
          <div class="dictionary-manager-stats">
            <div class="dictionary-stat-card">
              <span>当前选择</span>
              <strong id="dictionaryManagerCurrent">未选择字典文件</strong>
            </div>
            <div class="dictionary-stat-card">
              <span>字典目录</span>
              <strong id="dictionaryManagerDirectory">未设置目录</strong>
            </div>
          </div>
          <div class="dictionary-table-wrap">
            <table class="dictionary-table">
              <thead>
                <tr>
                  <th class="dictionary-col-check"></th>
                  <th>名称</th>
                  <th>路径</th>
                  <th class="dictionary-col-size">大小</th>
                </tr>
              </thead>
              <tbody id="dictionaryTableBody"></tbody>
            </table>
            <div id="dictionaryEmptyState" class="dictionary-empty" hidden>当前没有可用字典，先添加文件或选择目录。</div>
          </div>
          <select id="dictionarySelect" hidden aria-hidden="true"></select>
          <input id="wordlist" type="hidden" />
          <input id="wordlistDir" type="hidden" />
        </div>
      </section>
    </main>
  `;
  createIcons({ icons });
}

function qs(id) {
  return document.querySelector(`#${id}`);
}

async function callSidecar(action, payload = {}) {
  const response = await invoke("sidecar", { action, payload });
  if (!response?.ok) throw new Error(response?.error || "sidecar 调用失败");
  return response.result;
}

function collectSettings() {
  return {
    hashcat_path: qs("hashcatPath").value.trim(),
    default_wordlist: qs("wordlist").value.trim(),
    wordlist: qs("wordlist").value.trim(),
    wordlist_dir: qs("wordlistDir").value.trim(),
    shell: qs("shell").value,
    device: qs("device").value.trim(),
    attack: document.querySelector("#attackModes button.active")?.dataset.attack || "3",
    charset1: qs("charset1").value.trim(),
    charset2: qs("charset2").value.trim(),
    charset3: qs("charset3").value.trim(),
    charset4: qs("charset4").value.trim(),
    mask: qs("mask").value.trim(),
    workload: qs("workload").value.trim(),
    outfile: qs("outfile").value.trim(),
    variant: qs("variant").value
  };
}

function collectPayload(mode = state.inputMode) {
  return {
    input_path: mode === "file" ? state.selectedFilePath : "",
    hash_text: mode === "hash" ? qs("hashText").value.trim() : "",
    settings: collectSettings()
  };
}

function setStatus(message, kind = "info") {
  qs("runtimeNotice").className = `notice ${kind}`;
  qs("runtimeNotice").querySelector("span").textContent = message;
}

function setModeStatusText(text = "-") {
  state.last.modeText = text || "-";
  qs("modeStatus").textContent = state.last.modeText;
}

function updateInputSourceStatus() {
  const source = qs("inputSourceStatus");
  if (state.inputMode === "file") {
    source.textContent = state.selectedFilePath
      ? `文件 · ${basename(state.selectedFilePath)}`
      : "文件 · 未选择";
  } else {
    source.textContent = qs("hashText").value.trim()
      ? "粘贴 · 已填写"
      : "粘贴 · 待输入";
  }
}

function setHashInsight({ status, detail, mode = "-", kind = "" }) {
  const statusEl = qs("hashDetectStatus");
  const modeEl = qs("hashDetectMode");
  statusEl.textContent = status;
  statusEl.className = kind;
  modeEl.textContent = mode;
  modeEl.className = kind === "bad" ? "bad" : kind === "good" ? "good" : "";
  qs("hashDetectDetail").textContent = detail;
  setModeStatusText(mode);
}

function cancelAutoDetect() {
  if (state.autoDetectTimer) {
    clearTimeout(state.autoDetectTimer);
    state.autoDetectTimer = null;
  }
  state.autoDetectRequestId += 1;
}

function refreshInputModeState() {
  document.querySelectorAll("#inputModes button").forEach((button) => {
    button.classList.toggle("active", button.dataset.inputMode === state.inputMode);
  });
  document.querySelectorAll("[data-input-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.inputPanel !== state.inputMode;
  });
  updateInputSourceStatus();

  if (state.inputMode === "file") {
    cancelAutoDetect();
    setHashInsight(
      state.selectedFilePath
        ? {
            status: "待提取",
            detail: `已选择 ${basename(state.selectedFilePath)}，点击“提取”或“生成”继续。`,
            mode: "-",
            kind: ""
          }
        : {
            status: "等待文件",
            detail: "选择受保护文件后，会调用对应转换器提取 John / hash 输出。",
            mode: "-",
            kind: ""
          }
    );
    return;
  }

  const hashText = qs("hashText").value.trim();
  if (!hashText) {
    cancelAutoDetect();
    setHashInsight({
      status: "待输入",
      detail: "粘贴 John 输出或 hash 文本后，前台会自动识别 hashcat 模式。",
      mode: "-",
      kind: ""
    });
    return;
  }

  scheduleHashAutoDetect();
}

function setInputMode(mode) {
  if (!["file", "hash"].includes(mode)) return;
  state.inputMode = mode;
  refreshInputModeState();
}

function setSelectedFile(filePath) {
  state.selectedFilePath = filePath || "";
  if (!state.selectedFilePath) {
    qs("selectedFileName").textContent = "未选择文件";
    qs("selectedFilePath").textContent = "-";
    updateInputSourceStatus();
    if (state.inputMode === "file") refreshInputModeState();
    return;
  }
  const normalized = state.selectedFilePath.replaceAll("\\", "/");
  qs("selectedFileName").textContent = normalized.split("/").pop() || state.selectedFilePath;
  qs("selectedFilePath").textContent = state.selectedFilePath;
  updateInputSourceStatus();
  if (state.inputMode === "file") refreshInputModeState();
}

function setTab(tab) {
  state.selectedTab = tab;
  document.querySelectorAll(".tabs button").forEach((button) => button.classList.toggle("active", button.dataset.tab === tab));
  const text = {
    command: state.last.command,
    hash: state.last.rawOutput || state.last.hash,
    cache: state.last.cache,
    devices: state.last.devices,
    catalog: state.last.catalog
  }[tab] || "";
  qs("outputText").textContent = text || "暂无内容";
}

function setAttack(attack) {
  document.querySelectorAll("#attackModes button").forEach((button) => button.classList.toggle("active", button.dataset.attack === attack));
}

function applyParsedResult(result) {
  state.lastDetectedResult = result;
  state.last.hash = result.hash;
  state.last.rawOutput = result.raw_output || result.raw_line || result.hash;
  const modeText = `-m ${result.mode.mode} ${result.mode.description}`;
  const formatName = result.mode.format_name || result.format_name || result.format_id || "已识别输入";
  setHashInsight({
    status: "已识别",
    detail: `${formatName} · 将使用 ${modeText}`,
    mode: modeText,
    kind: "good"
  });
  if (state.inputMode === "hash") {
    qs("hashText").value = state.last.rawOutput;
  }
  updateInputSourceStatus();
}

async function autoDetectHash() {
  const hashText = qs("hashText").value.trim();
  if (state.inputMode !== "hash" || !hashText) return;
  const requestId = ++state.autoDetectRequestId;
  state.autoDetectTimer = null;
  setHashInsight({
    status: "识别中",
    detail: "正在自动识别 hashcat 模式，请稍等片刻。",
    mode: "-",
    kind: ""
  });

  try {
    const result = await callSidecar("extract", collectPayload("hash"));
    if (requestId !== state.autoDetectRequestId || state.inputMode !== "hash") return;
    state.lastDetectedResult = result;
    state.last.hash = result.hash;
    state.last.rawOutput = result.raw_output || result.raw_line || result.hash;
    const modeText = `-m ${result.mode.mode} ${result.mode.description}`;
    const formatName = result.mode.format_name || result.format_name || result.format_id || "已识别输入";
    setHashInsight({
      status: "已识别",
      detail: `${formatName} · 将使用 ${modeText}`,
      mode: modeText,
      kind: "good"
    });
    updateInputSourceStatus();
  } catch (error) {
    if (requestId !== state.autoDetectRequestId || state.inputMode !== "hash") return;
    setHashInsight({
      status: "未识别",
      detail: error.message || String(error),
      mode: "-",
      kind: "bad"
    });
  }
}

function scheduleHashAutoDetect() {
  cancelAutoDetect();
  const hashText = qs("hashText").value.trim();
  if (state.inputMode !== "hash" || !hashText) {
    setHashInsight({
      status: "待输入",
      detail: "粘贴 John 输出或 hash 文本后，前台会自动识别 hashcat 模式。",
      mode: "-",
      kind: ""
    });
    return;
  }
  setHashInsight({
    status: "等待识别",
    detail: "暂停输入后会自动识别 hashcat 模式。",
    mode: "-",
    kind: ""
  });
  state.autoDetectTimer = setTimeout(() => {
    void autoDetectHash();
  }, 420);
}

function renderCatalog() {
  const formats = state.app?.catalog_formats || [];
  const converters = state.app?.converters || [];
  const converterText = converters.map((item) => {
    const status = item.ready ? "可运行" : item.status;
    const target = item.script_name || item.binary_name || item.source_name || "";
    return `${status} | ${item.label}: ${(item.suffixes || []).join(", ")}${target ? ` | ${target}` : ""}`;
  }).join("\n");
  const formatText = formats
    .map((item) => {
      const modes = (item.hashcat_modes || []).map((mode) => `-m ${mode.mode}`).join(", ");
      return `${item.id} | ${item.name} | ${item.status} | ${modes}`;
    })
    .join("\n");
  state.last.catalog = `Converters\n${converterText || "-"}\n\nCatalog\n${formatText || "-"}`;
  setTab("catalog");
}

function wordlistOption(item) {
  const label = item.label || item.name || item.path;
  return `<option value="${escapeHtml(item.path)}">${escapeHtml(label)}</option>`;
}

function basename(value) {
  const normalized = String(value || "").trim().replace(/[\\/]+$/, "");
  if (!normalized) return "";
  const parts = normalized.split(/[/\\]/);
  return parts[parts.length - 1] || normalized;
}

function formatFileSize(size) {
  const value = Number(size);
  if (!Number.isFinite(value) || value < 0) return "-";
  if (value < 1024) return `${value} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let scaled = value / 1024;
  let unitIndex = 0;
  while (scaled >= 1024 && unitIndex < units.length - 1) {
    scaled /= 1024;
    unitIndex += 1;
  }
  const digits = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2;
  return `${scaled.toFixed(digits)} ${units[unitIndex]}`;
}

function setDictionaryManagerOpen(open) {
  qs("dictionaryManager").hidden = !open;
  document.body.classList.toggle("dialog-open", open);
}

function dictionaryEntries() {
  const bundled = state.app?.dictionaries || [];
  const directoryWordlists = state.app?.wordlists || [];
  const selectedPath = qs("wordlist").value.trim();
  const entries = [];
  const seen = new Set();

  const pushEntry = (item, sourceLabel) => {
    if (!item?.path || seen.has(item.path)) return;
    seen.add(item.path);
    entries.push({
      name: item.label || item.name || basename(item.path),
      path: item.path,
      size: item.size,
      sourceLabel,
    });
  };

  bundled.forEach((item) => pushEntry(item, "内置"));
  directoryWordlists.forEach((item) => pushEntry(item, "目录"));

  if (selectedPath && !seen.has(selectedPath)) {
    entries.unshift({
      name: basename(selectedPath) || selectedPath,
      path: selectedPath,
      size: null,
      sourceLabel: "手动路径",
    });
  }

  return entries;
}

function syncDictionarySelection() {
  const select = qs("dictionarySelect");
  const currentValue = qs("wordlist").value.trim();
  if (!currentValue) {
    select.value = "";
    return;
  }
  select.value = currentValue;
  if (select.value !== currentValue) select.selectedIndex = 0;
}

function renderDictionaryTable() {
  const body = qs("dictionaryTableBody");
  const empty = qs("dictionaryEmptyState");
  const selectedPath = qs("wordlist").value.trim();
  const entries = dictionaryEntries();

  if (!entries.length) {
    body.innerHTML = "";
    empty.hidden = false;
    return;
  }

  empty.hidden = true;
  body.innerHTML = entries.map((item) => {
    const checked = item.path === selectedPath;
    return `
      <tr class="${checked ? "active" : ""}" data-wordlist-path="${escapeHtml(item.path)}">
        <td class="dictionary-col-check"><input type="radio" name="dictionaryChoice" ${checked ? "checked" : ""} aria-label="选择 ${escapeHtml(item.name)}" /></td>
        <td>
          <div class="dictionary-name-stack">
            <span class="dictionary-name">${escapeHtml(item.name)}</span>
            <span class="dictionary-row-meta">${escapeHtml(item.sourceLabel)}</span>
          </div>
        </td>
        <td class="dictionary-path-cell" title="${escapeHtml(item.path)}">${escapeHtml(item.path)}</td>
        <td class="dictionary-col-size">${formatFileSize(item.size)}</td>
      </tr>
    `;
  }).join("");
}

function updateDictionaryUi() {
  const bundled = state.app?.dictionaries || [];
  const directoryWordlists = state.app?.wordlists || [];
  const selectedPath = qs("wordlist").value.trim();
  const selectedDirectory = qs("wordlistDir").value.trim();
  const scannedDirectory = state.app?.wordlist_dir || "";
  const directoryReady = Boolean(selectedDirectory) && selectedDirectory === scannedDirectory;
  const selectedBundled = bundled.find((item) => item.path === selectedPath);
  const selectedFromDirectory = directoryWordlists.find((item) => item.path === selectedPath);
  const totalCandidates = bundled.length + directoryWordlists.length;

  const summary = qs("dictionarySummary");
  const chip = qs("dictionarySourceChip");
  const wordlistHint = qs("wordlistHint");
  const wordlistDirHint = qs("wordlistDirHint");
  const managerSummary = qs("dictionaryManagerSummary");
  const managerCurrent = qs("dictionaryManagerCurrent");
  const managerDirectory = qs("dictionaryManagerDirectory");

  let summaryText = "";
  let directoryMeta = "";
  let managerSummaryText = "";

  if (!selectedDirectory) {
    chip.textContent = bundled.length ? `内置 ${bundled.length}` : "未加载";
    summaryText = bundled.length
      ? "主界面只保留当前字典，候选列表和目录管理已移到字典库。"
      : "当前没有候选字典，先在字典库里添加文件或选择目录。";
    directoryMeta = "未设置目录时，只显示内置字典。";
    managerSummaryText = bundled.length
      ? `当前共有 ${bundled.length} 个内置字典，可在字典库中集中切换。`
      : "当前没有可用字典，先添加文件或选择目录。";
  } else if (!directoryReady) {
    chip.textContent = "目录待刷新";
    summaryText = "目录路径已改动，保存配置或刷新环境后会重新扫描候选字典。";
    directoryMeta = "目录已修改，当前候选列表还没有重新加载。";
    managerSummaryText = "目录路径已经更新，重新扫描后才会出现在下方列表。";
  } else {
    chip.textContent = `内置 ${bundled.length} · 目录 ${directoryWordlists.length}`;
    summaryText = directoryWordlists.length
      ? `当前共加载 ${totalCandidates} 个候选字典，主界面只显示当前选择。`
      : "目录已设置，但还没有扫描到 .txt / .dic / .lst 字典。";
    directoryMeta = directoryWordlists.length
      ? `已从当前目录发现 ${directoryWordlists.length} 个候选文件。`
      : "当前目录没有发现可用字典文件。";
    managerSummaryText = directoryWordlists.length
      ? `当前共加载 ${totalCandidates} 个候选字典，单击列表即可切换。`
      : "目录已设置，但还没有发现可用的字典文件。";
  }

  summary.textContent = summaryText;
  managerSummary.textContent = managerSummaryText;

  if (selectedPath) {
    const selectedItem = selectedBundled || selectedFromDirectory;
    const source = selectedBundled ? "内置字典" : selectedFromDirectory ? "目录字典" : "手动路径";
    const label = selectedItem?.label || selectedItem?.name || basename(selectedPath);
    wordlistHint.textContent = label;
    wordlistDirHint.textContent = `${source} · ${directoryMeta}`;
    managerCurrent.textContent = `${label} · ${source}`;
  } else {
    wordlistHint.textContent = "未选择字典文件";
    wordlistDirHint.textContent = directoryMeta;
    managerCurrent.textContent = "未选择字典文件";
  }

  managerDirectory.textContent = selectedDirectory || "未设置目录";
  wordlistHint.title = selectedPath || wordlistHint.textContent;
  wordlistDirHint.title = wordlistDirHint.textContent;
  chip.title = summary.textContent;
  managerCurrent.title = selectedPath || managerCurrent.textContent;
  managerDirectory.title = selectedDirectory || managerDirectory.textContent;
  syncDictionarySelection();
  renderDictionaryTable();
}

function renderWordlistSelect(result) {
  const bundled = result.dictionaries || [];
  const directoryWordlists = result.wordlists || [];
  const wordlistDir = result.wordlist_dir || "";
  let html = `<option value="">选择字典文件...</option>`;
  if (bundled.length) {
    html += `<optgroup label="内置字典">${bundled.map(wordlistOption).join("")}</optgroup>`;
  }
  if (wordlistDir) {
    html += directoryWordlists.length
      ? `<optgroup label="字典目录">${directoryWordlists.map(wordlistOption).join("")}</optgroup>`
      : `<optgroup label="字典目录"><option value="" disabled>未找到 .txt/.dic/.lst 字典</option></optgroup>`;
  } else {
    html += `<optgroup label="字典目录"><option value="" disabled>先选择字典目录</option></optgroup>`;
  }
  const select = qs("dictionarySelect");
  select.innerHTML = html;
  updateDictionaryUi();
}

function setCharsetCount(count) {
  const nextCount = Math.max(1, Math.min(4, count));
  state.charsetCount = nextCount;
  document.querySelectorAll("[data-charset-row]").forEach((row) => {
    const index = Number(row.dataset.charsetRow);
    row.hidden = index > nextCount;
  });
  qs("addCharset").disabled = nextCount >= 4;
}

function addCharset() {
  if (state.charsetCount >= 4) return;
  setCharsetCount(state.charsetCount + 1);
  qs(`charset${state.charsetCount}`).focus();
}

function charsetCountFromConfig(config) {
  for (let index = 4; index >= 2; index -= 1) {
    if ((config[`charset${index}`] || "").trim()) return index;
  }
  return 1;
}

function togglePlaceholderHelp() {
  const help = qs("placeholderHelp");
  const button = qs("togglePlaceholderHelp");
  const nextHidden = !help.hidden;
  help.hidden = nextHidden;
  button.setAttribute("aria-expanded", String(!nextHidden));
}

function fillState(result) {
  state.app = result;
  const { config, hashcat } = result;
  qs("configPath").textContent = result.config_path;
  qs("hashcatPath").value = config.hashcat_path || "";
  qs("shell").value = config.shell || "powershell";
  qs("device").value = config.device || "1";
  qs("charset1").value = config.charset1 || "?l?u?d";
  qs("charset2").value = config.charset2 || "";
  qs("charset3").value = config.charset3 || "";
  qs("charset4").value = config.charset4 || "";
  qs("mask").value = config.mask || "?1?1?1?1?1";
  qs("workload").value = config.workload || "";
  qs("outfile").value = config.outfile || "";
  qs("wordlist").value = config.default_wordlist || "dictionary/rockyou.txt";
  qs("wordlistDir").value = config.wordlist_dir || result.wordlist_dir || "";
  setCharsetCount(charsetCountFromConfig(config));
  setAttack(config.attack || "3");
  qs("hashcatStatus").textContent = hashcat.exists ? hashcat.path : "未找到";
  qs("hashcatStatus").className = hashcat.exists ? "good" : "bad";
  qs("potfileStatus").textContent = hashcat.potfile_exists ? hashcat.potfile_path : "无缓存";

  renderWordlistSelect(result);
}

async function refreshState() {
  const result = await callSidecar("state");
  fillState(result);
  setStatus("环境状态已刷新", "ok");
}

async function saveCurrentConfig() {
  const result = await callSidecar("save_config", { settings: collectSettings() });
  state.app.config = result.config;
  qs("configPath").textContent = result.config_path;
  setStatus("配置已保存", "ok");
}

function applyHashcatInfo(result) {
  qs("hashcatStatus").textContent = result.valid ? `${result.version || "可用"} · ${result.path}` : result.message || "未找到";
  qs("hashcatStatus").className = result.valid ? "good" : "bad";
  qs("potfileStatus").textContent = result.potfile_exists ? result.potfile_path : "无缓存";
}

async function validateHashcat({ saveWhenValid = false } = {}) {
  const result = await callSidecar("validate_hashcat", { hashcat_path: qs("hashcatPath").value.trim(), settings: collectSettings() });
  applyHashcatInfo(result);
  setStatus(result.message, result.valid ? "ok" : "bad");
  if (result.valid && saveWhenValid) {
    const saved = await callSidecar("save_config", { settings: collectSettings() });
    state.app.config = saved.config;
    qs("configPath").textContent = saved.config_path;
  }
  return result;
}

async function extractHash() {
  const result = await callSidecar("extract", collectPayload());
  applyParsedResult(result);
  setTab("hash");
  setStatus("Hash 已提取", "ok");
}

async function generateCommand() {
  const result = await callSidecar("generate", collectPayload());
  applyParsedResult(result);
  state.last.command = result.command;
  setTab("command");
  await saveCurrentConfig();
}

async function showCache() {
  const result = await callSidecar("show_cache", collectPayload());
  state.last.cache = result.output || "";
  setTab("cache");
  setStatus("缓存已读取", "ok");
}

async function clearCache() {
  if (!confirm("确定清除 hashcat potfile 缓存？")) return;
  const result = await callSidecar("clear_cache", collectPayload());
  state.last.cache = result.deleted ? `已删除：${result.potfile_path}` : `缓存文件不存在：${result.potfile_path}`;
  setTab("cache");
  await refreshState();
}

async function checkDevices() {
  const result = await callSidecar("hashcat_devices", collectPayload());
  state.last.devices = result.output || "没有设备输出";
  setTab("devices");
  setStatus("设备信息已读取", result.returncode === 0 ? "ok" : "warn");
}

async function runHashcat() {
  const result = await callSidecar("run_hashcat", collectPayload());
  applyParsedResult(result);
  state.last.command = result.command;
  setTab("command");
  setStatus("已打开 PowerShell 运行 hashcat", "ok");
}

async function chooseInputFile() {
  let selected;
  try {
    selected = await open({ multiple: false, filters: inputFileFilters() });
  } catch (_error) {
    selected = await open({ multiple: false });
  }
  if (selected) {
    setSelectedFile(selected);
    setInputMode("file");
  }
}

function clearInput() {
  cancelAutoDetect();
  setSelectedFile("");
  qs("hashText").value = "";
  state.lastDetectedResult = null;
  state.last.hash = "";
  state.last.rawOutput = "";
  state.last.command = "";
  setModeStatusText("-");
  setInputMode("file");
  setTab("command");
  setStatus("输入已清空", "ok");
}

async function chooseHashcat() {
  const selected = await open({ directory: true, multiple: false });
  if (selected) {
    qs("hashcatPath").value = selected;
    await validateHashcat({ saveWhenValid: true });
  }
}

async function chooseHashcatExe() {
  const selected = await open({ multiple: false, filters: [{ name: "hashcat executable", extensions: ["exe"] }] });
  if (selected) {
    qs("hashcatPath").value = selected;
    await validateHashcat({ saveWhenValid: true });
  }
}

async function chooseWordlist() {
  const selected = await open({ multiple: false, filters: [{ name: "Wordlists", extensions: ["txt", "dic", "lst", "list", "wordlist"] }] });
  if (selected) {
    qs("wordlist").value = selected;
    updateDictionaryUi();
  }
}

async function chooseWordlistDir() {
  const selected = await open({ directory: true, multiple: false });
  if (!selected) return;
  qs("wordlistDir").value = selected;
  await saveCurrentConfig();
  await refreshState();
}

async function chooseOutfile() {
  const selected = await save({ defaultPath: "johncat-cracked.txt" });
  if (selected) qs("outfile").value = selected;
}

function showAbout() {
  state.last.catalog = [
    "JohnCat",
    "A local John-to-hashcat command workbench.",
    "",
    `Converters: ${(state.app?.converters || []).length}`,
    `Catalog formats: ${(state.app?.catalog_formats || []).length}`,
    `Config: ${state.app?.config_path || "-"}`
  ].join("\n");
  setTab("catalog");
}

function closeMenus() {
  document.querySelectorAll(".menu-item.open").forEach((item) => {
    item.classList.remove("open");
    item.querySelector(":scope > button")?.setAttribute("aria-expanded", "false");
  });
}

function openMenu(item) {
  closeMenus();
  item.classList.add("open");
  item.querySelector(":scope > button")?.setAttribute("aria-expanded", "true");
}

function bindMenuBar() {
  const menuBar = document.querySelector(".menu-bar");
  const menuItems = document.querySelectorAll(".menu-item");

  menuItems.forEach((item) => {
    const button = item.querySelector(":scope > button");
    const panel = item.querySelector(".menu-panel");
    button.setAttribute("aria-haspopup", "menu");
    button.setAttribute("aria-expanded", "false");
    panel.setAttribute("role", "menu");
    panel.querySelectorAll("button").forEach((panelButton) => panelButton.setAttribute("role", "menuitem"));

    item.addEventListener("pointerenter", () => openMenu(item));
    button.addEventListener("click", (event) => {
      event.stopPropagation();
      openMenu(item);
    });
  });

  menuBar.addEventListener("pointerleave", closeMenus);
  document.addEventListener("click", (event) => {
    if (!menuBar.contains(event.target)) closeMenus();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMenus();
    if (event.key === "Escape" && !qs("dictionaryManager").hidden) setDictionaryManagerOpen(false);
  });
  document.querySelectorAll(".menu-panel button").forEach((button) => button.addEventListener("click", closeMenus));
}

function bindEvents() {
  const safe = (fn) => async () => {
    try {
      await fn();
    } catch (error) {
      setStatus(error.message || String(error), "bad");
    }
  };

  qs("refreshState").addEventListener("click", safe(refreshState));
  qs("saveConfig").addEventListener("click", safe(saveCurrentConfig));
  qs("extractHash").addEventListener("click", safe(extractHash));
  qs("generateCommand").addEventListener("click", safe(generateCommand));
  qs("showCache").addEventListener("click", safe(showCache));
  qs("clearCache").addEventListener("click", safe(clearCache));
  qs("checkDevices").addEventListener("click", safe(checkDevices));
  qs("runHashcat").addEventListener("click", safe(runHashcat));
  qs("pickInputFile").addEventListener("click", safe(chooseInputFile));
  qs("openInputFile").addEventListener("click", safe(chooseInputFile));
  qs("pickHashcat").addEventListener("click", safe(chooseHashcat));
  qs("pickHashcatExe").addEventListener("click", safe(chooseHashcatExe));
  qs("validateHashcat").addEventListener("click", safe(validateHashcat));
  qs("hashcatPath").addEventListener("blur", safe(validateHashcat));
  qs("hashcatPath").addEventListener("keydown", (event) => {
    if (event.key === "Enter") safe(validateHashcat)();
  });
  qs("openDictionaryManager").addEventListener("click", () => setDictionaryManagerOpen(true));
  qs("closeDictionaryManager").addEventListener("click", () => setDictionaryManagerOpen(false));
  qs("dictionaryManager").addEventListener("click", (event) => {
    if (event.target.id === "dictionaryManager") setDictionaryManagerOpen(false);
  });
  qs("pickWordlist").addEventListener("click", safe(chooseWordlist));
  qs("pickWordlistDir").addEventListener("click", safe(chooseWordlistDir));
  qs("addCharset").addEventListener("click", addCharset);
  qs("togglePlaceholderHelp").addEventListener("click", togglePlaceholderHelp);
  qs("pickOutfile").addEventListener("click", safe(chooseOutfile));
  qs("copyOutput").addEventListener("click", safe(async () => {
    await navigator.clipboard.writeText(qs("outputText").textContent);
    setStatus("已复制当前输出", "ok");
  }));

  qs("menuOpenFile").addEventListener("click", safe(chooseInputFile));
  qs("menuClearInput").addEventListener("click", clearInput);
  qs("menuSaveConfig").addEventListener("click", safe(saveCurrentConfig));
  qs("menuWordlistDir").addEventListener("click", () => setDictionaryManagerOpen(true));
  qs("menuRefreshState").addEventListener("click", safe(refreshState));
  qs("menuDevices").addEventListener("click", safe(checkDevices));
  qs("menuShowCache").addEventListener("click", safe(showCache));
  qs("menuClearCache").addEventListener("click", safe(clearCache));
  qs("menuCatalog").addEventListener("click", renderCatalog);
  qs("menuAbout").addEventListener("click", showAbout);

  qs("dictionaryTableBody").addEventListener("click", (event) => {
    const row = event.target.closest("[data-wordlist-path]");
    if (!row) return;
    qs("wordlist").value = row.dataset.wordlistPath || "";
    updateDictionaryUi();
  });
  document.querySelectorAll("#inputModes button").forEach((button) => {
    button.addEventListener("click", () => setInputMode(button.dataset.inputMode));
  });
  qs("dictionarySelect").addEventListener("change", (event) => {
    if (event.target.value) qs("wordlist").value = event.target.value;
    updateDictionaryUi();
  });
  qs("hashText").addEventListener("input", () => {
    if (state.inputMode !== "hash") {
      state.inputMode = "hash";
      refreshInputModeState();
      return;
    }
    scheduleHashAutoDetect();
  });
  qs("wordlist").addEventListener("input", updateDictionaryUi);
  qs("wordlistDir").addEventListener("input", updateDictionaryUi);
  document.querySelectorAll("#attackModes button").forEach((button) => {
    button.addEventListener("click", () => setAttack(button.dataset.attack));
  });
  document.querySelectorAll(".tabs button").forEach((button) => {
    button.addEventListener("click", () => setTab(button.dataset.tab));
  });
}

renderShell();
bindMenuBar();
bindEvents();
setSelectedFile("");
setInputMode("file");
setTab("command");
refreshState().catch((error) => setStatus(error.message || String(error), "bad"));
