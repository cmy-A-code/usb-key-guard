# -*- coding: utf-8 -*-
"""Chatbox USB 安全钥匙守护（key-guard）
==========================================
2026-10-17 安全体系 U 盘化 · 与 usb-vault/vault_guard.py 同构的常驻守护。

职责（只做这三件事，静默无窗）：
  1. 每 2 秒对 USB 安全钥匙做【深度校验】（内容指纹 + 授权盘卷序列）。
  2. 状态边沿（插入/拔出/克隆嫌疑）→ 留痕（key-guard.log + audit.log）。
  3. 钥匙失效期间（拔出/无有效钥匙）：若急停守候正在运行 → 立即停守候
     （杀 guard.pid 登记进程[白名单校验] + 清理 guard.pid/heartbeat/spec），
     使全部自动化动作即刻进入 fail-closed 拒绝态。
     授权依据：用户 2026-10-17 专项要求（"插着才能用，拔掉就不可用"）。
  4. 钥匙插回（INVALID→OK）：若上次是被【拔盘】打断的活守候，则自动重新拉起该守候
     （走 preflight.ps1 正规启动门，公告/徽标照旧），恢复原来的 tag/minutes。
     只恢复「守候/许可」，不重跑被打断的业务脚本（脚本自身已按铁律中止）。
     2026-10-31 用户明确授权新增（原设计"不自动起守候"作废，仅限本路径）：
       · 仅当 pending-resume 标记来自 key-guard 自己停掉的活守候才恢复；
       · 拔盘超过 RESUME_MAX_AGE（15 分钟）不恢复（防止隔天插盘莫名开工）；
       · STOP.flag 存在时不恢复（急停优先）；恢复失败只记日志、不循环重试。

不做：不重跑业务脚本、不碰 STOP.flag、不杀非守候进程、不因指纹跳变恢复。
启动：计划任务 ChatboxUSBKeyGuard（登录后自启）或手动 pythonw key-guard.py。
"""
import os
import sys
import json
import time
import ctypes
import subprocess
import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
GUIROOT = os.path.dirname(BASE)  # local tools root
LOG = os.path.join(BASE, "key-guard.log")
AUDIT = os.path.join(GUIROOT, "audit.log")
GUARD_PID = os.path.join(GUIROOT, "guard.pid")
CLEANUP_FILES = [GUARD_PID,
                 os.path.join(GUIROOT, "guard.heartbeat"),
                 os.path.join(GUIROOT, "guard.spec")]
POLL = 2.0
PROC_WHITELIST = ("powershell.exe", "pwsh.exe", "guard-host.exe")

# ---- 拔盘后插回自动恢复（2026-10-31 用户授权）----
PREFLIGHT = os.path.join(GUIROOT, "preflight.ps1")
STOP_FLAG = os.path.join(GUIROOT, "STOP.flag")
RESUME_FILE = os.path.join(BASE, "pending-resume.json")
RESUME_MAX_AGE = 900      # 拔盘超过 15 分钟：不自动恢复
RESUME_COOLDOWN = 20      # 两次自动恢复最小间隔（秒）
RESUME_TIMEOUT = 90       # preflight 启动超时
CREATE_NO_WINDOW = 0x08000000
DEFAULT_MINUTES = 120

sys.path.insert(0, BASE)
try:
    import keycheck
except Exception as e:  # fail-closed: 连校验库都没有就别跑
    with open(LOG, "a", encoding="utf-8") as f:
        f.write("FATAL: cannot import keycheck: %r\n" % e)
    sys.exit(2)


def log(msg):
    line = "[" + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "] " + msg
    try:
        if os.path.exists(LOG) and os.path.getsize(LOG) > 1024 * 1024:
            try:
                os.replace(LOG, LOG + ".old")
            except Exception:
                pass
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def audit(msg):
    try:
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    + " [usb-key] " + msg + "\n")
    except Exception:
        pass


def single_instance():
    ctypes.windll.kernel32.CreateMutexW(None, False, "ChatboxUSBKeyGuard")
    return ctypes.windll.kernel32.GetLastError() != 183


# ---- Windows 进程工具（ctypes 正确声明；2026-10-17 修复：默认 c_int 截断 64 位句柄
#      导致 CloseHandle 未真关（句柄泄漏）+ 尸体进程 OpenProcess 仍成功导致误判）----
from ctypes import wintypes

_k32 = ctypes.WinDLL('kernel32', use_last_error=True)
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.CloseHandle.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.TerminateProcess.restype = wintypes.BOOL
_k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
_k32.WaitForSingleObject.restype = wintypes.DWORD
_k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
_k32.GetProcessTimes.restype = wintypes.BOOL
_k32.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME)]

PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0


def proc_open(pid):
    h = _k32.OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, int(pid))
    return h if h else None


def proc_name_from_handle(h):
    buf = ctypes.create_unicode_buffer(1024)
    size = wintypes.DWORD(1024)
    if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
        return os.path.basename(buf.value).lower()
    return ""


def proc_creation_ts(h):
    c = wintypes.FILETIME(); e = wintypes.FILETIME(); k = wintypes.FILETIME(); u = wintypes.FILETIME()
    if _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
        v = (c.dwHighDateTime << 32) | c.dwLowDateTime
        return v / 10000000.0 - 11644473600.0
    return None



def read_guard_pid():
    try:
        with open(GUARD_PID, "r") as f:
            t = f.read().strip()
        if t.isdigit():
            return int(t)
    except Exception:
        pass
    return 0


def cleanup_guard_files():
    for p in CLEANUP_FILES:
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass


_last_resume = 0.0


def guard_alive():
    pid = read_guard_pid()
    if pid <= 0:
        return False
    h = proc_open(pid)
    if not h:
        return False
    try:
        if _k32.WaitForSingleObject(h, 0) == WAIT_OBJECT_0:
            return False
        return proc_name_from_handle(h) in PROC_WHITELIST
    finally:
        _k32.CloseHandle(h)


def guard_cmdline(pid):
    """只读读取守候进程命令行（用于记录原 -tag/-minutes）。失败返回空串。"""
    try:
        p = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "(Get-CimInstance Win32_Process -Filter \"ProcessId=%d\").CommandLine" % int(pid)],
            capture_output=True, text=True, timeout=5, creationflags=CREATE_NO_WINDOW)
        return (p.stdout or "").strip()
    except Exception:
        return ""


def parse_guard_args(cmdline):
    tag, minutes = "absafe", DEFAULT_MINUTES
    toks = (cmdline or "").split()
    for i, t in enumerate(toks[:-1]):
        lt = t.lower()
        if lt == "-tag":
            tag = toks[i + 1]
        elif lt == "-minutes":
            try:
                minutes = int(toks[i + 1])
            except Exception:
                pass
    return tag, minutes


def read_pending():
    try:
        with open(RESUME_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def write_pending(rec):
    try:
        with open(RESUME_FILE, "w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=1)
    except Exception as e:
        log("write pending-resume failed: %r" % e)


def clear_pending():
    try:
        if os.path.exists(RESUME_FILE):
            os.remove(RESUME_FILE)
    except Exception:
        pass


def mark_pending(trigger, pid, tag, minutes, cmdline=""):
    """拔盘打断活守候 → 记待恢复标记（同一次拔插只保留最早时间）。"""
    old = read_pending()
    if old and old.get("ts"):
        old.update({"trigger": trigger, "last_pid": pid, "tag": tag,
                    "minutes": minutes, "cmdline": cmdline})
        write_pending(old)
        return
    rec = {"ts": time.time(),
           "iso": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
           "trigger": trigger, "last_pid": pid, "tag": tag,
           "minutes": minutes, "cmdline": cmdline}
    write_pending(rec)
    log("PENDING RESUME armed (原守候 pid=%d tag=%s minutes=%s) —— 等钥匙插回" % (pid, tag, minutes))


def try_resume():
    """钥匙插回 → 若上次被拔盘打断过活守候，则走 preflight 正规启动门恢复。
    返回 True 表示确实恢复了守候。"""
    global _last_resume
    rec = read_pending()
    if not rec:
        return False
    try:
        age = time.time() - float(rec.get("ts") or 0)
    except Exception:
        age = 1e9
    if age > RESUME_MAX_AGE:
        clear_pending()
        log("RESUME SKIPPED: 拔盘已 %.0fs（>%ds），不自动恢复" % (age, RESUME_MAX_AGE))
        audit("USB key restored but auto-resume skipped (unplugged %.0fs > %ds)" % (age, RESUME_MAX_AGE))
        return False
    if (time.time() - _last_resume) < RESUME_COOLDOWN:
        return False
    if os.path.exists(STOP_FLAG):
        clear_pending()
        log("RESUME SKIPPED: 存在 STOP.flag（急停优先），不自动恢复守候")
        audit("USB key restored but auto-resume skipped (STOP.flag active)")
        return False
    if guard_alive():
        clear_pending()
        log("RESUME SKIPPED: 守候已在运行，无需恢复")
        return False
    if not os.path.exists(PREFLIGHT):
        log("RESUME SKIPPED: 找不到 preflight.ps1（启动门缺失，fail-closed）")
        audit("USB key restored but auto-resume skipped (preflight.ps1 missing)")
        clear_pending()
        return False
    tag = str(rec.get("tag") or "absafe")
    try:
        minutes = int(rec.get("minutes") or DEFAULT_MINUTES)
    except Exception:
        minutes = DEFAULT_MINUTES
    _last_resume = time.time()
    log("RESUMING guard via preflight (tag=%s minutes=%d, 拔盘 %.0fs 后插回)" % (tag, minutes, age))
    audit("USB key restored -> auto-resume guard (tag=%s minutes=%d age=%.0fs trigger=%s; "
          "2026-10-31 用户授权)" % (tag, minutes, age, rec.get("trigger")))
    try:
        p = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-WindowStyle", "Hidden", "-File", PREFLIGHT,
             "-Tag", tag, "-Minutes", str(minutes)],
            capture_output=True, text=True, timeout=RESUME_TIMEOUT,
            creationflags=CREATE_NO_WINDOW)
        rc = p.returncode
        out = ((p.stdout or "") + (p.stderr or "")).strip()
    except Exception as e:
        rc, out = -1, repr(e)
    # 无论成败都清标记：避免每 2s 反复重试刷屏
    clear_pending()
    if rc == 0 and guard_alive():
        log("RESUME OK: 守候已恢复（tag=%s minutes=%d）" % (tag, minutes))
        audit("GUARD RESUMED ok tag=%s minutes=%d" % (tag, minutes))
        return True
    tail = out[-300:].replace("\n", " | ")
    log("RESUME FAILED rc=%s out=%s" % (rc, tail))
    audit("GUARD RESUME FAILED rc=%s out=%s" % (rc, tail))
    return False


def stop_guard(trigger, allow_resume=False):
    """钥匙失效 → 停守候。2026-10-17 修复版：
    - OpenProcess/CloseHandle 正确声明（不再句柄泄漏）
    - 死亡判定 = WaitForSingleObject 内核确认（尸体进程不再误报"仍活着"）
    - 防 PID 复用：进程创建时间必须早于 guard.pid 文件时间（+30s 容差），否则拒杀
    allow_resume=True 且确实停掉了一个活守候时，记 pending-resume 供插回时自动恢复。
    返回 True 表示确实停掉了一个活着的守候。"""
    pid = read_guard_pid()
    if pid <= 0:
        return False
    cmdline = guard_cmdline(pid) if allow_resume else ""
    pid_mtime = 0.0
    try:
        pid_mtime = os.path.getmtime(GUARD_PID)
    except Exception:
        pass
    h = proc_open(pid)
    if not h:
        # 进程已不存在（或尸体已被系统回收）→ 只需清理残留文件
        had = os.path.exists(GUARD_PID)
        cleanup_guard_files()
        if had:
            log("守候进程不存在（pid=%d），已清理残留文件" % pid)
        return False
    dead = False
    try:
        if _k32.WaitForSingleObject(h, 0) == WAIT_OBJECT_0:
            # 进程已终止（句柄已 signaled）→ 清理残留
            cleanup_guard_files()
            log("守候已不在（pid=%d 已终止），已清理残留文件" % pid)
            return False
        name = proc_name_from_handle(h)
        if name not in PROC_WHITELIST:
            log("guard.pid=%d name='%s' 不在白名单（防误差），跳过" % (pid, name))
            return False
        cts = proc_creation_ts(h)
        if cts is None:
            log("guard.pid=%d 无法读取进程创建时间，拒绝误杀（fail-safe）" % pid)
            return False
        if pid_mtime and cts > pid_mtime + 30:
            log("guard.pid=%d 创建时间晚于 pid 文件 %.0fs（PID 复用嫌疑），拒绝误杀" % (pid, cts - pid_mtime))
            return False
        ok = _k32.TerminateProcess(h, 1)
        if not ok:
            log("TerminateProcess 失败 err=%d (pid=%d)" % (ctypes.get_last_error(), pid))
            return False
        dead = (_k32.WaitForSingleObject(h, 10000) == WAIT_OBJECT_0)
    finally:
        _k32.CloseHandle(h)
    if dead:
        cleanup_guard_files()
        log("守候已停止（pid=%d, %s）——钥匙失效自动锁定" % (pid, trigger))
        audit("GUARD STOPPED pid=%d trigger=%s (USB key invalid; 用户 2026-10-17 预授权：拔掉即锁)" % (pid, trigger))
        if allow_resume:
            tag, minutes = parse_guard_args(cmdline)
            mark_pending(trigger, pid, tag, minutes, cmdline)
        return True
    log("守候 pid=%d 在 10s 内未确认终止" % pid)
    audit("GUARD STOP FAILED pid=%d trigger=%s" % (pid, trigger))
    return False



def state_desc(r):
    if r.get("ok"):
        return "OK letter=%s" % r.get("letter")
    return "INVALID reason=%s%s" % (
        r.get("reason"),
        (" suspects=%s" % ",".join(r.get("suspects", []))) if r.get("suspects") else "")


def main():
    if not single_instance():
        log("another instance already running, exit")
        return
    log("key-guard started (pid=%d)" % os.getpid())
    last = None  # None=首轮
    last_fp_hash = None  # 指纹文件内容哈希（变更监测，2026-10-17 加固）
    while True:
        try:
            r = keycheck.check("deep")
            cur = "OK" if r.get("ok") else "INVALID"
            # 指纹文件变更监测（加固 v2）：连续有效期间，盘上指纹文件哈希跳变 => 告警+重锁
            if r.get("ok"):
                fph = r.get("fp_hash")
                if last_fp_hash is not None and fph and fph != last_fp_hash:
                    log("FINGERPRINT CHANGED on %s: (%s -> %s)" % (r.get("letter"), last_fp_hash[:12], str(fph)[:12]))
                    audit("FINGERPRINT FILE CHANGED on %s:\\key-fingerprint.json —— 已重锁，请核查（可能是重配或篡改）" % r.get("letter"))
                    stop_guard("fingerprint-changed")
                last_fp_hash = fph
            else:
                last_fp_hash = None
            if last is None:
                log("baseline: key=%s" % state_desc(r))
                # 启动首轮也执行一次防护（幂等：守候不在则不动作）
                if cur == "INVALID":
                    stop_guard("baseline " + str(r.get("reason")), allow_resume=True)
                else:
                    # 钥匙在场时收尾上一次拔盘留下的待恢复标记（超时/急停→清掉）
                    try_resume()
            elif cur != last:
                if cur == "OK":
                    log("KEY INSERTED (%s)" % state_desc(r))
                    audit("USB key inserted (%s)" % state_desc(r))
                    try_resume()
                else:
                    log("KEY REMOVED/INVALID (%s)" % state_desc(r))
                    audit("USB key removed/invalid (%s) —— 自动化已锁定" % state_desc(r))
                    stop_guard(str(r.get("reason")), allow_resume=True)
            else:
                # 状态未变但无效：持续兜底（防止有新守候被绕过启动）
                if cur == "INVALID":
                    stop_guard("sustained " + str(r.get("reason")), allow_resume=True)
            last = cur
            time.sleep(POLL)
        except Exception as e:
            log("ERROR: %r" % e)
            time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        import traceback
        try:
            with open(LOG, "a", encoding="utf-8") as f:
                f.write("FATAL(pid=%d): %s\n" % (os.getpid(), traceback.format_exc()))
        except Exception:
            pass
        raise
