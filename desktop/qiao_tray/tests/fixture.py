"""测试与界面冒烟用的示例状态。地址、名称、指纹都是虚构的。"""

import time

FP_A = "SHA256:9da5-fcd2-7adf-3c5c-9320-23a8-3d0e-9f71-718a-0c1e-55ab-90d3-1f6e-7c22-ab01-4e9d"
FP_B = "SHA256:8746-3cc3-bde0-4de0-e96a-4b9f-cc8e-8031-88e1-27f0-6a3d-b5c4-0e17-92dd-5f3a-c6b8"
FP_C = "SHA256:46a9-64e9-6d2f-a3c6-10ce-bf14-0f3e-21b9-f816-33a0-7be2-d4c5-91f7-08ab-6e2d-5c40"
DIGEST = "3f1c9a0e5b7d2468ace013579bdf02468ace13579bdf0246813579bdf0a1b2c3"


def row(direction, rid, stage, text, **kw):
    r = {"request_id": rid, "revision": 2, "peer": "dev-a", "proto": "tcp", "port": 22, "seconds": 8 * 3600, "rule_id": "r1",
         "state": "", "not_before": 0, "not_after": 0, "expires": 0, "applied": False, "created": 0, "updated": 0, "digest": DIGEST,
         "direction": direction, "peer_name": "开发笔记本", "peer_ip": "10.77.0.2", "peer_fingerprint": FP_A,
         "effective": False, "stage": stage, "stage_text": text, "cap_seconds": 0, "has_rule": True}
    r.update(kw)
    return r


def status(now=None, caller="operate"):
    now = int(time.time() if now is None else now)
    return {
        "updated_at": now,
        "self": {"device_id": "dev-b", "name": "推理服务器", "ip": "10.77.0.3", "fingerprint": FP_B, "cert_fingerprint": "SHA256:aaaa"},
        "gateway": "connected", "relay": "available", "control": "online", "signer": "ok", "policy_version": 5, "last_sync_ok": now - 3,
        "peers": [
            {"device_id": "dev-a", "name": "开发笔记本", "ip": "10.77.0.2", "fingerprint": FP_A, "related": True, "path": "direct", "since": now - 600, "online": "online", "online_at": now - 4},
            {"device_id": "dev-c", "name": "构建机 02", "ip": "10.77.0.6", "fingerprint": FP_C, "related": True, "path": "relay", "since": now - 60},
            {"device_id": "dev-d", "name": "财务终端", "ip": "10.77.0.4", "fingerprint": "SHA256:dddd", "related": False},
        ],
        "proof_valid_until": now + 240, "proof_issued_at": now - 60, "proof_sequence": 41,
        "outbound": [
            row("out", "req-71aa", "allowed", "✓ 已允许", port=8080, state="allowed", effective=True, not_before=now - 6000, not_after=now + 22320, updated=now - 6000),
            row("out", "req-80c3", "wait_peer", "已送达 · 待对端批准", updated=now - 180),
            row("out", "req-12f0", "ended", "已过期", peer="dev-c", peer_name="构建机 02", peer_ip="10.77.0.6", peer_fingerprint=FP_C, port=9000, updated=now - 86400),
        ],
        "inbound": [
            row("in", "req-5a1f", "wait_me", "待本机处理", proto="udp", port=5353, expires=now + 600, updated=now - 60),
            row("in", "req-41c0", "allowed", "✓ 已允许", peer="dev-c", peer_name="构建机 02", peer_ip="10.77.0.6", peer_fingerprint=FP_C, port=443,
                seconds=0, effective=True, applied=True, not_before=now - 9000, updated=now - 9000),
            row("in", "req-9d02", "apply_failed", "已同意 · 待生效（本机执行未完成）", peer="dev-c", peer_name="构建机 02", peer_ip="10.77.0.6",
                peer_fingerprint=FP_C, port=445, reason="规则未能下发", updated=now - 30),
        ],
        "pending_in": 1, "pending_out": 1, "event_seq": 7, "drop_out_dst": 0, "drop_out_src": 0, "drop_in_src": 0, "caller": caller,
    }
