<p align="center">
  <img src="assets/johncat-banner.svg" alt="JohnCat" width="820">
</p>

# JohnCat

JohnCat 是一个本地 John-to-hashcat 工作台。它把 John Jumbo 的 `*2john` 提取结果识别为 hashcat 可用的 hash 和 `-m` 模式，并生成可复制运行的 hashcat 命令。

当前已接入 Office、ZIP/ZIPX、7z、ZIP/7z SFX EXE 和一批 Python 版 John 转换器；RAR、KeePass、BitLocker、RACF、GPG 现已优先走 Python，并保留已编译转换器作为兜底。OpenVMS UAF 也已补上 Python 转换脚本，可提取 `$V$` John 哈希。

## 软件界面

<p align="center">
  <img src="assets/johncat-ui-placeholder.png">
</p>

## 目录

- `tauri-app/`: Tauri 桌面版前端和 Rust 壳。
- `johncat_sidecar.py`: Tauri 调用的 Python sidecar。
- `johncat_cmd.py`: 命令生成、John hash 解析和 hashcat 模式识别。
- `johncat_config.py`: `%APPDATA%\JohnCat\config.json` 配置读写。
- `john_converters/`: John 转换器、源码暂存、可执行转换器目录和 catalog 数据。
- `dictionary/`: 打包时嵌入的字典目录，本地构建需要准备 `dictionary/rockyou.txt`。
- `package_johncat.*`: 一键打包入口。
- `build_tauri.*`: Tauri 构建和调试入口。

## 运行

前后端联调：

```powershell
cd .\tauri-app
npm run tauri dev
```

只检查前端构建：

```powershell
cd .\tauri-app
npm run build
```

命令行生成：

```cmd
johncat_cmd.cmd "example\新建 XLS 工作表.xls"
```

直接传 John 输出：

```cmd
johncat_cmd.cmd --hash-line "file.xls:$oldoffice$4*..."
```

只输出命令：

```cmd
johncat_cmd.cmd --hash-line "file.xls:$oldoffice$4*..." --only-command
```

列出已知模式和 catalog：

```cmd
johncat_cmd.cmd --list-modes
```

## 一键打包

双击运行：

```cmd
package_johncat.cmd
```

默认生成单文件程序：

```text
dist\JohnCat.exe
```

命令行可选安装器目标：

```powershell
.\package_johncat.ps1 -BundleTarget nsis
.\package_johncat.ps1 -BundleTarget msi
```

可选参数：

```powershell
.\package_johncat.ps1 -NoOpen
```

## Tauri 调试

进入 Tauri 前端目录后可以启动桌面调试版：

```powershell
cd .\tauri-app
npm install
npm run tauri dev
```

重建 sidecar 和桌面程序由打包脚本处理：

```powershell
.\build_tauri.ps1
```

默认输出单文件程序：

```text
dist\JohnCat.exe
```

如需安装器，可在网络和 Tauri 打包依赖准备好后使用：

```powershell
.\build_tauri.ps1 -BundleTarget nsis
.\build_tauri.ps1 -BundleTarget msi
```

## 配置

首次运行会创建：

```text
%APPDATA%\JohnCat\config.json
```

示例：

```json
{
  "hashcat_path": "hashcat",
  "default_wordlist": "dictionary\\rockyou.txt",
  "wordlist_dir": "",
  "shell": "powershell",
  "device": "1",
  "attack": "3",
  "charset1": "?l?u?d",
  "charset2": "",
  "charset3": "",
  "charset4": "",
  "mask": "?1?1?1?1?1",
  "workload": "",
  "outfile": ""
}
```

配置写入用户 AppData，不写入 exe 内部或安装目录。`johncat.exe` 会内嵌 sidecar、转换器和 `rockyou.txt`，首次运行时释放到 `%LOCALAPPDATA%\JohnCat\embedded-runtime\`；hashcat 不内嵌，`hashcat_path` 可以是 PATH 中的 `hashcat`，也可以是用户在界面里选择的 hashcat 目录。除内置 `rockyou.txt` 外，其他字典文件建议放在用户自己的目录中，并在界面里通过“字典目录”选择。

## 扩展转换器

JohnCat 已把参考 catalog 放在：

```text
john_converters\catalog\
```

新增格式的建议流程：

1. 把新的 `*2john` 脚本放入 `john_converters/scripts/`，或把 C 源码放入 `john_converters/sources/`。
2. 如果是源码型转换器，优先用 `john_converters/build_converters.ps1` 编译 exe；如果已改写为 Python，放入 `john_converters/scripts/`。
3. 在 `john_converters/registry.py` 里登记扩展名、运行器、脚本名或可执行文件名。
4. 如果 hashcat `-m` 识别需要 marker，更新 `john_converters/catalog/john_hashcat_catalog.json`。
5. 在 sidecar 中接入该转换器的运行逻辑。

当前 Office 转换器来自 John the Ripper：

```text
john_converters\scripts\office2john.py
```

## 致谢

JohnCat 的本地转换与命令生成工作流建立在这些优秀开源项目之上：

- [hashcat/hashcat](https://github.com/hashcat/hashcat)：提供 GPU 加速的密码恢复引擎和丰富的 hash 模式生态。
- [openwall/john](https://github.com/openwall/john)：提供 John the Ripper Jumbo 以及大量 `*2john` 转换器生态。

感谢这些项目和维护者。JohnCat 不隶属于上述项目，相关名称、代码和数据按各自许可证使用。

## License

JohnCat 自有代码和文档使用 MIT License，详见 [LICENSE](LICENSE)。
