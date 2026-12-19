# -*- coding: utf-8 -*-
"""pygate.py —— 浏览器/自动化脚本的 USB 钥匙门（Python 侧）
2026-11-01 用户要求：DSH 与 Chatbox 双侧都要插盘才能做 GUI / 浏览器自动化；文件读写等操作不受限。

用法（脚本入口处、真正启动浏览器之前）：
    import os, sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "usb-security"))
    from pygate import require_key
    require_key("browser-playwright")

无钥匙 → 打印 NOKEY-5 并 exit 5（fail-closed），同时写 audit.log。
只读操作（列页面、读文本、截图）由各入口自行决定是否调用本门。
"""
import datetime
import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
GUIROOT = os.path.dirname(BASE)          # local tools root
AUDIT = os.path.join(GUIROOT, "audit.log")


def audit(msg):
    try:
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    + " [usb-key] " + msg + "\n")
    except Exception:
        pass


def require_key(tag="", mode="fast"):
    """校验 USB 安全钥匙；通过返回校验结果，失败直接 exit 5。"""
    if BASE not in sys.path:
        sys.path.insert(0, BASE)
    try:
        import keycheck
        r = keycheck.check(mode)
    except Exception as e:
        print("NOKEY-5: 钥匙校验库不可用（fail-closed）%r" % (e,))
        audit("BROWSER REFUSED(tag=%s) exit=5 reason=keycheck-error %r" % (tag, e))
        sys.exit(5)
    if r.get("ok"):
        audit("BROWSER ALLOWED(tag=%s mode=%s letter=%s)" % (tag, mode, r.get("letter")))
        return r
    reason = r.get("reason")
    print("NOKEY-5: 无有效 USB 安全钥匙（reason=%s）—— 浏览器自动化需插授权 U 盘（fail-closed）" % (reason,))
    print("  说明：usb-security\\README.md；自检：check-key.ps1 -Mode Deep")
    audit("BROWSER REFUSED(tag=%s) exit=5 reason=%s" % (tag, reason))
    sys.exit(5)


if __name__ == "__main__":
    require_key("selftest")
    print("KEY-OK")
