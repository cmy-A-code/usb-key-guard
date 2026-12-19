# USB 安全钥匙体系（usb-security）
> 2026-10-17 建成 · 用户专项要求："把所有与安全有关的东西挪到 U 盘里——插着才能用，拔掉就不可用"
> 目录：本仓库

## 一句话
本机全部「自动化操控许可」绑定到授权 U 盘上的一把**防伪钥匙** `cbx-key.dat`：
**插着 = 正常使用；拔掉 = 守候被杀、动作全拒、全程留痕。** 与 USB 保险箱（kf.dat）同一哲学。

## 开工前检查：DSH 必须是完全权限（2026-11-08 用户定）
用钥匙权限（GUI / 浏览器自动化 / admin-channel）之前，先确认 DSH 会话的文件策略是 **`danger-full-access`**。否则钥匙门放行了、动作仍会被沙箱挡掉，表现成"钥匙没问题却跑不动"的假故障；审计日志也可能写不进去。

- **运行时看**：会话上下文里的 `Current DSH file policy` 应为 `danger-full-access`。
- **配置看**：`$DSH_HOME\cordis.patch.yml` 的 `permission` 段，要求 `defaultPreset: danger-full-access`（该预设 = `sandbox: danger-full-access` + `approval: never`）：
  ```powershell
  Select-String -Path "$DSH_HOME\cordis.patch.yml" -Pattern "defaultPreset"
  ```
- 改 `defaultPreset` 只影响**新会话**；已有会话的权限写在会话事件里，要在会话内切换或按会话补写。
- 顺序固定：**先确认 DSH 完全权限 → 再查 U 盘钥匙 → 再动手**。任何一项不满足就停手报告，不拿降级权限硬跑。

## 机制

### 钥匙文件与指纹（防伪 · 加固 v2 2026-10-17）
- 钥匙 = U 盘根目录 `cbx-key.dat`（32 字节随机内容；隐藏+系统属性）。
- 指纹 = **钥匙同一块盘上的** `key-fingerprint.json`（锚在盘上；本机副本不参与校验）。
- **仅认可移动盘**（DRIVE_REMOVABLE）：固定盘上的一切素材（含完全一致的克隆）都不作数。
- 校验方式（防伪，绝不只看文件名/存在性）：
  - **快速校验**：可移动盘上钥匙内容 SHA256 == 同盘指纹 → 通过。
  - **深度校验**：再要求该盘卷序列号 == 指纹.serial → 通过。
  - 指纹文件变更 → key-guard 告警+重锁（防"盘在场时偷换"）。
  - 任何素材缺失/异常 → **fail-closed 一律拒绝**。

- 钥匙 = U 盘根目录 `cbx-key.dat`（32 字节随机内容；隐藏+系统属性）。
- 指纹 = `key-fingerprint.json`（本目录；记录钥匙**内容**的 SHA256 + 授权盘的**卷序列号**）。
- 校验方式（防伪，绝不只看文件名/存在性）：
  - **快速校验**：任一盘上的 `cbx-key.dat` 内容 SHA256 == 指纹 → 通过。（毫秒级，热路径用）
  - **深度校验**：内容匹配 **且** 该文件所在盘的卷序列号 == 授权序列 → 通过。（低频路径用）
  - 内容对但盘不对（钥匙被复制到别的盘）→ 视为**克隆嫌疑**，拒绝。
  - 指纹库缺失/读取失败 → **fail-closed 一律拒绝**。

### 五层接入（fail-closed）
| 层 | 组件 | 模式 | 表现 |
|---|---|---|---|
| 启动门 | `preflight.ps1`（GUI 开工） | 深度 | 无钥匙 → 拒绝开工 `exit 5` |
| 启动门 | `panic-guard.ps1`（守候本体直调） | 深度 | 无钥匙 → 拒绝起守候 `exit 5` |
| 动作门 | `invoke-guarded.ps1`（唯一动作闸门） | 快速 | 无钥匙 → `ABORTED` `exit 5` |
| 动作门 | `gx.py`（Python 执行器热路径） | 快速 | 无钥匙 → `ABORTED (SEC-L2)` `exit 5` |
| 非 GUI | `check-stop.ps1` / `run-reg.ps1` | 快速 | `NOKEY-5` / `RUNREG-ABORT-5` |
| 提权 | `admin-task\admin-exec.ps1`（admin-channel 执行器） | 深度 | 无钥匙 → `USBKEY-REFUSED` `exit 5` |
| 浏览器 | `browser\browser-playwright.py`、`edge-ctl\*.js` | 快速 | 无钥匙 → `NOKEY-5` `exit 5` |

- **拒绝码 5** = 无有效 USB 安全钥匙（与 9/8/7/6 并列；顺序在最后，不改变既有语义）。
- **只读操作**（截图/OCR/pxprobe/findtext 等）不受钥匙限制（"看"不拦，"动手"才拦）。
- **停止类操作**（收尾 end-session / 停守候 stop-guard / 清 flag clear-stop）不拦——安全方向的操作永远允许。
- 已知缝隙（有兜底，见"安全模型"）：`guard-host.exe` 与 `gx.exe` 为原生程序（不重编，SAC 风险），未内置钥匙检查；但 ①启动门前置 ②闸门层拒绝 ③守护"拔掉即杀守候" 三重兜底覆盖。

### 浏览器自动化钥匙门（2026-11-01 用户要求）
- 用户要求：**DSH 与 Chatbox 双侧都要插盘才能做 GUI / 浏览器自动化；修改文件等操作不用**。
- 两个薄门：`pygate.py`（Python 侧 `require_key()`）、`edge-ctl\_keygate.js`（Node 侧 `requireKey()`）——都调 `keycheck` 快速校验，失败打印 `NOKEY-5` 并 `exit 5`，写 `audit.log`（`[usb-key] BROWSER ALLOWED/REFUSED`）。
- 覆盖入口：`browser-playwright.py`、`pw-ctl.js`（动作命令 click/fill/wait/eval/nav 要钥匙；**只读命令 pages/status/text/shot 免检**）、`pw-eval.js`、`pw-front.js`、`activate-reg.js`、`activate-tdt.js`、`close-browser.js`、`close-tabs.js`。免检：`list-pages.js`、`pw-cookie.js`（只读）。
- 已知缝隙（如实声明）：**手写脚本直连 CDP 端口 / 外部 CLI（npx 工具）/ DSH 的 pwsh 里现写 Playwright 代码，拦不住**——门只覆盖本机固化入口，这类情况靠规则约束；文件读写与普通命令不经过钥匙门（用户明确要求）。
- 测试：`..\dispatch-assets\usb-security\tests\t15-keygate-test.py`（13 项正/负路径全过）；真实入口端到端（`browser-playwright.py --eval` 返回 ok=true）已实测。

### 常驻守护
| 组件 | 作用 | 启动 |
|---|---|---|
| `key-guard.py`（pythonw 无窗） | 每 2s 深度校验；拔钥匙 → **立即停守候**（杀 guard.pid 进程+清理状态文件+审计）；插钥匙 → 记录 | 登录+看护 |
| `guard-keeper.ps1` + 任务 `ChatboxGuardKeeper` | 每 2 分钟检查 vault-guard / key-guard，谁不在拉谁（自愈） | 登录 30s + 每 2 分钟 |

- 拔钥匙延迟：key-guard ≤2s 发现 → 守候即死 → 正在跑的自动化由三层检查 0.1–0.5s 内自停。
- 留痕：`key-guard.log`（本目录）+ `audit.log`（工具目录，`[usb-key]` 标签）。
- 停守候授权依据：用户 2026-10-17 明确要求"拔掉就不可用"（预授权）；日志注明。

### 拔盘后插回：自动恢复守候（2026-10-31 用户授权）
- 触发链：**拔盘** → key-guard 停掉活守候 → 写 `pending-resume.json`（记录原守候的 `-tag` / `-minutes`，从 guard-host.exe 命令行读出）→ **钥匙插回（INVALID→OK）** → 自动调用 `preflight.ps1` 走的正规启动门把守候拉回来（带原 tag/minutes，公告与徽标照旧，不是绕过闸门）。
- 日志：`key-guard.log` 出现 `PENDING RESUME armed` → `RESUMING guard via preflight` → `RESUME OK`；`audit.log` 出现 `USB key restored -> auto-resume guard (...)` / `GUARD RESUMED ok`。
- 不恢复的情形（fail-safe）：拔盘超过 **15 分钟**（`RESUME_MAX_AGE`，防隔天插盘莫名开工）、存在 `STOP.flag`（急停优先）、守候已在跑、`preflight.ps1` 缺失、指纹跳变导致的重锁；恢复失败只写日志不循环重试。
- 边界（如实）：恢复的是**守候/许可**，被中断的业务脚本（flow-*.ps1）不会自动重跑——它已按闸门铁律自行中止；要继续就重新发起该流程。
- 测试：`..\dispatch-assets\usb-security\tests\t11-resume-sim.py`（隔离状态机，26 项全过）；真机端到端见 `t11b-e2e-unplug.py` / `t11c-e2e-resume.py`。

### 相关加固（同批）
- **vault-guard**（保险箱守护）：`find_key` 从"看文件名"升级为"文件大小+SHA256 指纹"（`usb-vault\kf-fingerprint.json`）；假 kf.dat 不再触发挂载尝试；指纹缺失 fail-closed。
- 两个守护（vault/key）都加了**顶层崩溃取证**（未捕获异常写 `FATAL` 行到各自日志）。

## 日常使用
- **插着 U 盘**：一切照常（所有既有安全流程 9/8/7/6 不变，只是多一道钥匙门）。
- **拔掉 U 盘**：≤2s 后守候消失、后续所有动作被拒（5/8）；插回即恢复资格，并在 15 分钟内自动把被打断的守候拉回来（见上节）。
- **自检命令**：
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File "...\usb-security\check-key.ps1" -Mode Deep
  # KEY-OK mode=Deep letter=E  /  KEY-FAIL mode=Deep reason=no-key（reason: no-key / clone-suspect / no-fingerprint）
  ```
- **看守护状态**：任务管理器找 pythonw（`vault_guard.py` / `key-guard.py`）；日志 `key-guard.log` / `guard-keeper.log`。

## 应急与重配
1. **换了新 U 盘 / 格式化旧盘** → 插上新盘。**必须有可移动盘在场**，运行：
   `powershell -NoProfile -ExecutionPolicy Bypass -File "<工具目录>\usb-security\setup-key.ps1"`（唯一可移动盘自动；多块用 `-Drive X`；无盘=拒绝）→ 在盘上生成新钥匙+新指纹 → 自校验。（旧盘作废。）
2. **钥匙文件丢失** → 同上，插任意一块可移动盘重配。
3. **整套机制回滚** → 恢复 8 个 `.bk-before-usbkey-20261017`（另有 5 个 `.bk-before-hardening-20261017b`）备份文件 + 删除任务 `ChatboxGuardKeeper`。
4. **排障**：
   - `KEY-FAIL reason=no-key`：没插可移动盘 / 钥匙或指纹缺失 / 内容不匹配 → 先检查盘。
   - `KEY-FAIL reason=clone-suspect`：找到内容匹配的钥匙但盘序列不符 → 盘不对。
   - key-guard 不在跑 → 等 ≤2 分钟 keeper 自动拉起，或 `schtasks /Run /TN "ChatboxGuardKeeper"`。
5. **注意**：**无绕过后门**（硬原则）。无盘在场时：副本无效、自配被拒、无物可篡（已被实测证明）。应急=插对盘 / 插任意盘重配。
## 安全模型与局限
- **防**：
  - 没插盘时的自动化滥用；
  - 同名假文件冒充（须内容指纹，防伪不看文件名）；
  - 钥匙素材被复制到别的盘/固定盘（须同盘指纹 + 可移动盘 + 卷序列）；
  - **自配/自模拟**（加固 v2）：无盘在场时——指纹锚不在本机（无物可篡）、setup 被拒（无法自造钥匙）、固定盘副本无效（实测：D: 放完全一致的副本也拒绝）；
  - 拔盘后继续执行（≤2s 锁）；
  - 盘在场时的指纹偷换（key-guard 哈希监测 → 告警+重锁）。
- **不防（如实声明）**：拿到整只原盘+物理接触的对手（盘在=授权窗口，与保险箱同哲学）；本机被完全控制；U 盘**在场时**的"换钥匙/改配置"（无法与合法操作区分——全部留痕，彻底锁死需硬件密钥/用户密码签名，待确认）。
- **已知时序缝隙**：拔盘 → 守候被杀 ≤2s（key-guard 轮询）；若 key-guard 恰好死掉，keeper ≤2 分钟内拉活（窗口内 gx.exe 直调可能仍通，其他通道立即拒）。
## 文件清单
| 文件 | 作用 |
|---|---|
| `keycheck.py` / `keycheck.ps1` | 校验核心库（Python / PowerShell 两实现，算法一致） |
| `check-key.ps1` | 命令行自检（exit 0/5） |
| `setup-key.ps1` | 生成/重配钥匙（唯一配钥匙入口） |
| `key-guard.py` | 常驻守护（拔掉即锁） |
| `pygate.py` | 浏览器自动化钥匙门（Python 侧，`require_key()`） |
| `..\edge-ctl\_keygate.js` | 浏览器自动化钥匙门（Node 侧，`requireKey()`） |
| `key-fingerprint.json` | 指纹库（防伪锚点） |
| `pending-resume.json` | 拔盘打断活守候的待恢复标记（插回自动恢复用；正常时为不存在） |
| `key-guard.log` | 守护日志 |
| `..\guard-keeper.ps1` / `..\guard-keeper-launch.vbs` / `..\ChatboxGuardKeeper.task.xml` | 看护（每 2 分钟自愈） |

## 设计/测试文档
- 设计：`..\dispatch-assets\usb-security\design-usb-security.md`
- 测试报告：`..\dispatch-assets\usb-security\report-usb-security.md`
