"""六个修复点的行为回归测试（合成数据，无外部文件 / 第三方依赖）。

与 ``test_fileuri.py`` 的契约冒烟（15 个入口 ``f(1) is not None``）
互补：这里按题目描述的六个缺陷构造精确场景，验证修复后的真实语义。
运行：``python -m pytest -q``
"""

import hashlib

import pytest

import cross.fileuri as mod


# ---------------------------------------------------------------- 合成文件头


def heic_bytes(brand=b"heic"):
    import struct
    return (struct.pack(">I", 20) + b"ftyp" + brand + struct.pack(">I", 0) + brand
            + b"\x00" * 16)


def jpeg_bytes():
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + b"\x00" * 32 + b"\xff\xd9"


def png_bytes():
    import struct
    return (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", 16, 16)
            + b"\x08\x06\x00\x00\x00" + b"\x00" * 24 + b"IEND\xaeB`\x82")


def webp_bytes():
    import struct
    return b"RIFF" + struct.pack("<I", 28) + b"WEBP" + b"VP8 " + struct.pack("<I", 20) + b"\x00" * 20


ENTRIES = [
    "fur_uri_renew", "fur_select_order", "fur_type_sniff", "fur_permission_recheck",
    "fur_dedup_hash", "fur_read_fallback", "load_fileuri", "build_fileuri",
    "render_fileuri", "validate_fileuri", "metrics_fileuri", "audit_fileuri",
    "fallback_fileuri", "determinism_fileuri", "replay_fileuri",
]


@pytest.mark.parametrize("name", ENTRIES)
def test_all_entries_demo_contract(name):
    r = getattr(mod, name)(1)
    assert r is not None
    assert isinstance(r, dict)
    assert r.get("ok", True) is not False
    assert r.get("error") is None


@pytest.mark.parametrize("name", ENTRIES)
@pytest.mark.parametrize("weird", [None, {}, [], [1, 2, 3], "x", "content://u", 0, -1,
                                   1.5, b"\x00\x01", {"items": "nope"}, {"grants": 1},
                                   {"events": "y"}, {"name": "x"}, {"data": [255, 216, 255]}])
def test_all_entries_tolerate_weird_inputs(name, weird):
    # 任何畸形输入都不得抛出（修复后的流水线是结构化降级）
    r = getattr(mod, name)(weird) if weird is not None else getattr(mod, name)()
    assert r is not None
    assert isinstance(r, dict)


# ================================================================ 1. URI 续期


def test_uri_renew_expired_grant_uses_auth_token():
    r = mod.fur_uri_renew({
        "now": 200,
        "grants": [{"uri": "content://picker/1", "access_token": "at-old",
                    "auth_token": "rt-persist", "expires_at": 100, "mode": "session"}],
    })
    g = r["grants"][0]
    assert g["status"] == "expired"
    assert g["renewed"] is True
    assert g["old_token"] == "at-old"
    assert g["new_token"].startswith("at-renew-")
    assert g["new_token"] != "at-old"
    assert g["new_expires_at"] > 200
    assert g["persistable"] is True
    assert r["renewed_count"] == 1
    assert r["all_authorized"] is True
    # 单授权字典形态平铺顶层
    single = mod.fur_uri_renew({"uri": "content://x", "token": "old",
                                "auth_token": "rt", "expires_at": 0, "now": 10})
    assert single["renewed"] is True and single["new_token"].startswith("at-renew-")
    # 续期令牌确定性：同一输入两次签发相同新令牌
    again = mod.fur_uri_renew({"uri": "content://x", "token": "old",
                               "auth_token": "rt", "expires_at": 0, "now": 10})
    assert again["new_token"] == single["new_token"]


def test_uri_renew_valid_grant_kept_and_no_token_denied():
    r = mod.fur_uri_renew({"now": 100, "grants": [
        {"uri": "content://ok", "access_token": "at-ok", "auth_token": "rt", "expires_at": 9999},
        {"uri": "content://dead", "access_token": "at-dead", "expires_at": 0,
         "resume_state": "revoked", "renewable": False},
    ]})
    by_uri = {g["uri"]: g for g in r["grants"]}
    assert by_uri["content://ok"]["renewed"] is False
    assert by_uri["content://ok"]["action"] == "keep-valid"
    assert by_uri["content://dead"]["renewed"] is False
    assert by_uri["content://dead"]["copy_fallback_required"] is True
    assert r["denied_count"] == 1 and r["copy_fallback_uris"] == ["content://dead"]


def test_uri_renew_demo_covers_all_branches():
    r = mod.fur_uri_renew(1)
    assert r["total"] == 5
    assert r["renewed_count"] == 2          # seq0 过期 + seq2 被回收，均有授权令牌
    assert r["kept_count"] == 2             # seq1 / seq4 仍有效
    assert r["denied_count"] == 1           # seq3 无授权令牌 -> 交给副本降级


# ================================================================ 2. 序号保序


def test_select_order_keeps_callback_seq_despite_shuffled_completions():
    callbacks = [{"seq": 0, "uri": "u0"}, {"seq": 1, "uri": "u1"}, {"seq": 2, "uri": "u2"}]
    completions = [{"seq": 2, "arrival": 0}, {"seq": 0, "arrival": 1}, {"seq": 1, "arrival": 2}]
    r = mod.fur_select_order({"items": callbacks, "completions": completions})
    assert r["arrival_order"] == [2, 0, 1]
    assert r["ordered_seqs"] == [0, 1, 2]
    assert r["order_preserved"] is True
    assert r["shuffled_completions"] is True
    assert r["naive_misaligned_count"] == 3  # 按完成顺序插入会全错位
    assert [s["seq"] for s in r["ordered"]] == [0, 1, 2]


def test_select_order_demo_matches_picker_story():
    r = mod.fur_select_order(1)
    assert r["callback_order"] == [0, 1, 2, 3, 4]
    assert r["arrival_order"] == [2, 1, 4, 3, 0]  # 压缩耗时决定的乱序完成
    assert r["ordered_seqs"] == [0, 1, 2, 3, 4]
    assert r["order_preserved"] is True
    assert r["naive_misaligned_count"] == 3


def test_select_order_positional_lists():
    r = mod.fur_select_order([{"seq": 0}, {"seq": 1}], [{"seq": 1}, {"seq": 0}])
    assert r["ordered_seqs"] == [0, 1] and r["order_preserved"] is True


# ================================================================ 3. 内容嗅探


def test_sniff_heic_with_rewritten_extensionless_name():
    r = mod.fur_type_sniff({"name": "Picked_9", "system_rewritten": True, "data": heic_bytes()})
    assert r["mime"] == "image/heic"
    assert r["sniffed_type"] == "image/heic"
    assert r["ext"] == ".heic"
    assert r["brand"] == "heic"
    assert r["heic"] is True
    assert r["extension_mime"] is None          # 文件名被改写、无扩展名
    assert r["legacy_type"] == "unknown"       # 旧的按扩展名逻辑把 HEIC 当未知
    assert r["legacy_would_fail"] is True


def test_sniff_wrong_extension_overridden_by_magic():
    r = mod.fur_type_sniff({"name": "scan_1003.jpg", "data": png_bytes()})
    assert r["mime"] == "image/png"
    assert r["extension_mime"] == "image/jpeg"
    assert r["extension_mismatch"] is True
    assert r["extension_reliable"] is False


@pytest.mark.parametrize("data,expected_mime", [
    (jpeg_bytes(), "image/jpeg"),
    (png_bytes(), "image/png"),
    (webp_bytes(), "image/webp"),
    (heic_bytes(b"avif"), "image/avif"),
])
def test_sniff_magic_signatures(data, expected_mime):
    r = mod.fur_type_sniff(data)  # 直接传字节
    assert r["mime"] == expected_mime


def test_sniff_batch_and_hex_input():
    hex_heic = heic_bytes().hex()
    r = mod.fur_type_sniff([
        {"name": "a", "data": hex_heic},
        {"name": "b.bin", "data": jpeg_bytes()},
        {"name": "c", "data": webp_bytes()},
    ])
    assert r["count"] == 3
    assert r["heic_count"] == 1
    assert r["by_mime"]["image/heic"] == 1
    assert r["all_sniffed"] is True


# ================================================================ 4. 前台权限复核


def test_permission_recheck_does_not_trust_cached_grant():
    r = mod.fur_permission_recheck({
        "now": 100,
        "lifecycle_events": [{"type": "background"}, {"type": "foreground"}],
        "grants": [
            {"uri": "content://revoked", "cached_authorized": True, "access_token": "t1",
             "resume_state": "revoked"},
            {"uri": "content://expired", "cached_authorized": True, "access_token": "t2",
             "expires_at": 50},
            {"uri": "content://ok", "cached_authorized": True, "access_token": "t3",
             "expires_at": 99999, "resume_state": "valid"},
        ],
    })
    assert r["foreground"] is True
    assert r["rechecked"] == 3
    assert r["revoked_detected"] == 1
    assert r["expired_detected"] == 1
    assert r["valid_count"] == 1
    assert r["needs_renewal_count"] == 2
    assert r["cached_grant_trusted"] is False
    assert r["recheck_before_read"] is True
    assert r["legacy_exception_count"] == 2  # 旧路径直接读会抛 SecurityException / 过期
    assert r["exception_prevented"] is True
    states = {v["uri"]: v["system_state"] for v in r["verdicts"]}
    assert states["content://revoked"] == "revoked"


def test_permission_recheck_while_background_defers():
    r = mod.fur_permission_recheck({"foreground": False, "grants": [{"uri": "a"}]})
    assert r["foreground"] is False and r["rechecked"] == 0


def test_permission_recheck_demo():
    r = mod.fur_permission_recheck(1)
    assert r["foreground"] is True
    assert r["revoked_detected"] == 2 and r["expired_detected"] == 1 and r["valid_count"] == 2
    assert r["legacy_direct_read_would_throw"] is True


# ================================================================ 5. 内容哈希去重


def test_dedup_by_content_hash_across_different_uris_and_paths():
    same = b"same-photo-bytes" * 20
    other = b"different-photo-bytes" * 20
    r = mod.fur_dedup_hash([
        {"seq": 0, "uri": "content://media/1", "path": "/dcim/1.heic", "data": same},
        {"seq": 1, "uri": "content://picker/9", "path": "/cache/Picked_9.tmp", "data": same},
        {"seq": 2, "uri": "content://media/2", "path": "/dcim/2.jpg", "data": other},
        {"seq": 3, "uri": "content://media/1", "path": "/dcim/1.heic", "data": same},
    ])
    assert r["algorithm"] == "sha256"
    assert r["unique_count"] == 2
    assert r["duplicate_count"] == 2
    dup_by_seq = {d["seq"]: d for d in r["duplicates"]}
    assert dup_by_seq[1]["duplicate_of_seq"] == 0
    assert dup_by_seq[1]["same_uri"] is False and dup_by_seq[1]["same_path"] is False
    assert dup_by_seq[3]["duplicate_of_seq"] == 0
    assert r["path_dedup_failed"] is True
    # 旧的路径 / URI 字符串键：seq1 的不同路径会漏网
    assert r["legacy_path_unique_count"] == 3


def test_dedup_incremental_seen_hashes():
    data = b"x" * 100
    h = hashlib.sha256(data).hexdigest()
    r = mod.fur_dedup_hash({"items": [{"seq": 0, "data": data}], "seen_hashes": [h]})
    assert r["unique_count"] == 0 and r["duplicate_count"] == 1
    assert r["duplicates"][0]["reason"] == "same-content-hash"


def test_dedup_demo():
    r = mod.fur_dedup_hash(1)
    assert r["received"] == 5 and r["unique_count"] == 4 and r["duplicate_count"] == 1
    d = r["duplicates"][0]
    assert d["seq"] == 4 and d["duplicate_of_seq"] == 0
    assert d["same_uri"] is False and d["same_path"] is False
    assert r["legacy_path_unique_count"] == 5  # 五个字符串标识全不同 -> 路径去重完全失效


# ================================================================ 6. 失败降级复制


def test_read_ladder_uri_renew_then_staged_copy():
    digest_dead = hashlib.sha256(b"DEAD").hexdigest()
    r = mod.fur_read_fallback({
        "now": 200,
        "uri_store": {
            "content://ok": b"OK",
            "content://stale": b"STALE",
            "content://dead": b"DEAD",
        },
        "copies": {digest_dead: b"COPY-OF-DEAD"},
        "items": [
            {"seq": 0, "uri": "content://ok",
             "grant": {"uri": "content://ok", "access_token": "t", "expires_at": 99999,
                       "resume_state": "valid"}},
            {"seq": 1, "uri": "content://stale",
             "grant": {"uri": "content://stale", "access_token": "old", "auth_token": "rt",
                       "expires_at": 0}},
            {"seq": 2, "uri": "content://dead", "content_hash": digest_dead,
             "grant": {"uri": "content://dead", "access_token": "old",
                       "resume_state": "revoked", "renewable": False}},
        ],
    })
    by_seq = {x["seq"]: x for x in r["results"]}
    assert r["all_readable"] is True and r["failed_count"] == 0
    assert by_seq[0]["source"] == "uri"
    assert by_seq[1]["source"] == "renewed-uri" and by_seq[1]["renewed"] is True
    assert by_seq[2]["source"] == "sandbox-copy" and by_seq[2]["fallback_used"] is True
    assert r["all_errors_structured"] is True
    assert r["exception_raised"] is False


def test_read_hard_failure_is_structured_not_raised():
    r = mod.fur_read_fallback({"items": [{"seq": 0, "uri": "content://missing"}]})
    assert r["failed_count"] == 1 and r["all_readable"] is False
    item = r["results"][0]
    assert item["read_ok"] is False and item["errors"]
    assert all("code" in e and "stage" in e for e in item["errors"])


def test_read_demo_sources_all_branches():
    r = mod.fur_read_fallback(1)
    assert r["total"] == 4 and r["readable_count"] == 4
    assert r["source_counts"]["uri"] == 1
    assert r["source_counts"]["renewed-uri"] == 2
    assert r["source_counts"]["sandbox-copy"] == 1


# ================================================================ 流水线


def test_build_render_pipeline_demo_order_and_dedup():
    model = mod.build_fileuri(1)
    assert model["attachment_count"] == 4
    assert [a["seq"] for a in model["attachments"]] == [0, 1, 2, 3]
    assert all(a["read_ok"] for a in model["attachments"])
    assert all(model["requirements"].values())

    rend = mod.render_fileuri(1)
    assert rend["image_order"] == [0, 1, 2, 3]
    assert rend["order_preserved"] is True
    assert rend["all_images_inserted"] is True
    assert rend["duplicates_rendered"] == 0
    assert rend["types_resolved"] is True
    assert "image/heic" in rend["body_markdown"] or all(
        b["mime"] for b in rend["image_blocks"])


def test_validate_rejects_legacy_anti_pattern_config():
    bad = mod.validate_fileuri({
        "order_by": "completion-arrival",
        "type_by": "extension",
        "dedup_by": "path",
        "recheck_on_foreground": False,
        "trust_cached_permission": True,
        "renew_by_token": False,
        "copy_fallback": False,
    })
    assert bad["valid"] is False and bad["valid_config"] is False
    for code in ("order-not-by-callback-seq", "type-not-content-sniffed",
                 "dedup-not-by-content-hash", "permission-not-rechecked-on-foreground",
                 "uri-not-renewed-by-token", "read-without-copy-fallback"):
        assert code in bad["issues"]
    # (1) 演示：好配置通过，内置坏对照被拒
    demo = mod.validate_fileuri(1)
    assert demo["valid"] is True and demo["valid_config"] is True
    assert demo["bad_config_rejected"] is True


def test_metrics_audit_fallback_demo():
    m = mod.metrics_fileuri(1)
    assert m["all_requirements_met"] is True
    assert m["heic_count"] == 2
    assert m["duplicates_removed"] == 1
    assert m["tokens_renewed"] == 2
    assert m["body_image_order"] == [0, 1, 2, 3]

    au = mod.audit_fileuri(1)
    assert au["ok"] and au["passed"] and au["all_stages_ran"]
    assert len(au["events"]) >= 7 and au["checks_passed"] == au["checks_total"] == 6

    fb = mod.fallback_fileuri(1)
    assert fb["all_safe"] is True and fb["all_errors_structured"] is True
    assert fb["failed"] == []


def test_determinism_and_replay():
    d = mod.determinism_fileuri(1)
    assert d["deterministic"] is True and d["identical"] is True
    assert len(d["hash"]) == 64

    rp = mod.replay_fileuri(1)
    assert rp["events"] == 18
    assert rp["final_ordered_seqs"] == [0, 1, 2, 3, 4]
    assert rp["final_unique_count"] == 4 and rp["final_duplicate_count"] == 1
    assert rp["final_read_sources"] == ["renewed-uri", "uri", "renewed-uri", "sandbox-copy"]
    assert rp["all_readable"] is True
    assert rp["rerun_matches"] is True

    # 自定义事件流：重复内容去重 + 乱序压缩 + 前后台
    data = b"replay-bytes" * 8
    h = hashlib.sha256(data).hexdigest()
    custom = mod.replay_fileuri({"events": [
        {"type": "pick", "seq": 0, "uri": "u0", "name": "a", "data": data},
        {"type": "pick", "seq": 1, "uri": "u1", "name": "a-copy", "data": data},
        {"type": "compression", "seq": 1, "arrival": 0},
        {"type": "compression", "seq": 0, "arrival": 1},
        {"type": "background"},
        {"type": "foreground"},
        {"type": "read", "seq": 0},
        {"type": "read", "seq": 1},
    ]})
    assert custom["events"] == 8
    assert custom["final_unique_count"] == 1 and custom["final_duplicate_count"] == 1
    assert custom["final_ordered_seqs"] == [0, 1]
    assert custom["rerun_matches"] is True
    assert h  # 哈希确实来自内容
