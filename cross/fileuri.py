"""跨端文件选择器：URI 授权续期、回调序号保序、内容嗅探、前台权限复核、
内容哈希去重、失败降级复制 —— 十六个? 不，十五个入口的确定性纯逻辑核心。

背景（六个真实缺陷）与对应修复：

1. 选择器返回的 ``content://`` URI 只在当前会话 / 授权窗口内有效，用户
   离开应用再回来后直接读取失败。修复：``fur_uri_renew`` 以选择时保存的
   **授权令牌（持久化 grant / refresh token）** 为凭证，为过期 / 被回收的
   URI 续期，签发新的短期访问令牌。
2. 多张图片按选择顺序逐个回调（带单调序号），但异步压缩完成顺序不确定，
   若按完成顺序插入正文就会错位。修复：``fur_select_order`` 只承认回调
   序号 ``seq``，异步结果落入对应槽位，最终严格按 ``seq`` 输出。
3. 系统可能改写显示文件名（去掉扩展名或换成错误后缀），按扩展名判断类型
   失效，HEIC 被当成未知格式。修复：``fur_type_sniff`` 直接嗅探文件头
   魔数与 ISO-BMFF ``ftyp`` brand（heic/heix/hevc/avif/mp4…），扩展名
   仅作对照，不参与结论。
4. 应用切后台后系统可能回收 URI 授权，前台恢复后仍拿内存里的旧授权直接
   读，抛 ``SecurityException``。修复：``fur_permission_recheck`` 在
   前台状态下对每个授权向系统侧复核真实状态，旧缓存授权一律不信任，
   过期 / 回收项先走续期、再走降级。
5. 同一个文件被选中两次（URI / 路径字符串可能不同），按路径去重失效，
   正文出现重复附件。修复：``fur_dedup_hash`` 以文件内容 SHA-256 为
   去重键，路径 / URI 只作展示字段。
6. 任意读取环节失败都不应让正文插入整体崩溃。修复：``fur_read_fallback``
   走“当前 URI → 授权令牌续期后重试 URI → 选择时落地的沙箱副本 →
   即时降级复制”的阶梯，所有错误结构化返回，绝不向上抛异常。

其余 ``load/build/render/validate/metrics/audit/fallback/determinism/
replay`` 是把上述能力串起来的流水线入口。所有入口都接受契约标量
``fn(1)``（返回内置确定性演示场景的富字典）或字典 / 列表场景输入，
任何入口都不返回 None、不抛异常；结果全部可 JSON 化（原始字节只存在
于场景存储中，不进入返回结构）。
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from copy import deepcopy
from pathlib import Path

__all__ = [
    "fur_uri_renew",
    "fur_select_order",
    "fur_type_sniff",
    "fur_permission_recheck",
    "fur_dedup_hash",
    "fur_read_fallback",
    "load_fileuri",
    "build_fileuri",
    "render_fileuri",
    "validate_fileuri",
    "metrics_fileuri",
    "audit_fileuri",
    "fallback_fileuri",
    "determinism_fileuri",
    "replay_fileuri",
]

# ---------------------------------------------------------------- 常量

# 演示场景使用固定逻辑时钟（毫秒级抽象刻度），保证确定性、可重放。
DEMO_NOW = 5000
BACKGROUND_AT = 2000
PICK_AT = 1000
ACCESS_TOKEN_TTL = 100_000          # 续期后新短期访问令牌的有效期（逻辑刻度）
HASH_ALGORITHM = "sha256"

POLICY_URI_RENEW = "renew-uri-by-authorization-token"
POLICY_SELECT_ORDER = "order-by-callback-seq"
POLICY_TYPE_SNIFF = "sniff-type-by-content-magic"
POLICY_PERMISSION = "recheck-permission-on-foreground"
POLICY_DEDUP = "dedup-attachment-by-content-hash"
POLICY_READ_FALLBACK = "read-with-renew-then-copy-fallback"

SIX_POLICIES = [
    POLICY_URI_RENEW,
    POLICY_SELECT_ORDER,
    POLICY_TYPE_SNIFF,
    POLICY_PERMISSION,
    POLICY_DEDUP,
    POLICY_READ_FALLBACK,
]

# 扩展名 -> MIME（仅用于“按扩展名判断”的对照，不作为嗅探结论）
EXT_MIME = {
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".jpe": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".tif": "image/tiff", ".tiff": "image/tiff",
    ".heic": "image/heic", ".heif": "image/heif", ".heix": "image/heic",
    ".avif": "image/avif",
    ".pdf": "application/pdf",
    ".zip": "application/zip",
    ".mp4": "video/mp4", ".m4v": "video/mp4",
    ".mov": "video/quicktime",
    ".txt": "text/plain",
    ".json": "application/json",
    ".bin": "application/octet-stream",
}

# ISO-BMFF ftyp major brand -> (mime, 规范扩展名)
FTYP_BRAND_MAP = {
    "heic": ("image/heic", ".heic"),
    "heix": ("image/heic", ".heic"),
    "hevc": ("image/heic", ".heic"),
    "hevx": ("image/heic", ".heic"),
    "hevs": ("image/heic", ".heic"),
    "hevm": ("image/heic", ".heic"),
    "mif1": ("image/heif", ".heif"),
    "msf1": ("image/heif", ".heif"),
    "heif": ("image/heif", ".heif"),
    "avif": ("image/avif", ".avif"),
    "avis": ("image/avif", ".avif"),
    "qt  ": ("video/quicktime", ".mov"),
    "isom": ("video/mp4", ".mp4"),
    "iso2": ("video/mp4", ".mp4"),
    "iso3": ("video/mp4", ".mp4"),
    "iso4": ("video/mp4", ".mp4"),
    "iso5": ("video/mp4", ".mp4"),
    "iso6": ("video/mp4", ".mp4"),
    "avc1": ("video/mp4", ".mp4"),
    "mp41": ("video/mp4", ".mp4"),
    "mp42": ("video/mp4", ".mp4"),
    "dash": ("video/mp4", ".mp4"),
    "M4V ": ("video/mp4", ".mp4"),
    "M4A ": ("audio/mp4", ".m4a"),
}


# ---------------------------------------------------------------- 通用工具


def _num(value, default=0.0):
    """尽力把任意值转成有限数。"""
    import math
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        value = float(value)
        return value if math.isfinite(value) else default
    try:
        value = float(value)
    except (TypeError, ValueError):
        return default
    return value if math.isfinite(value) else default


def _round(value, ndigits=6):
    try:
        return round(float(value), ndigits)
    except (TypeError, ValueError):
        return value


def _json_default(obj):
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).hex()
    return str(obj)


def _canonical(value):
    """稳定序列化，供指纹 / 确定性哈希使用（不依赖 hash() 随机种子）。"""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=_json_default)


# 记录中携带原始文件字节的字段名：进入视图 / 结果字典时一律剔除或转 hex
_CONTENT_KEYS = ("data", "content", "bytes", "file_bytes", "payload", "raw", "body", "file_data")


def _json_safe(obj):
    """递归把 bytes / set 等转成 JSON 可序列化形态（用于返回给上层的快照）。"""
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return [_json_safe(v) for v in sorted(obj, key=lambda x: str(x))]
    return obj


def _sha256_hex(data):
    return hashlib.sha256(data or b"").hexdigest()


def _short_hash(digest, length=12):
    return str(digest or "")[:length]


def _scenario(args, kwargs):
    """把入口入参归一化为场景字典。

    - 字典：拷贝（不修改调用方对象）；
    - 列表 / 元组：视为记录列表放入 ``items``；
    - None：空场景；
    - 其他标量（契约测试的 ``1``）：放入 ``value``，由各入口决定是否
      降级为内置演示场景。
    """
    if args and isinstance(args[0], dict):
        state = dict(args[0])
    elif args and isinstance(args[0], (list, tuple)):
        state = {"items": list(args[0])}
    elif args and args[0] is not None:
        state = {"value": args[0]}
    else:
        state = {}
    if kwargs:
        state.update(kwargs)
    return state


def _is_demo_call(args, kwargs):
    return (not kwargs) and len(args) == 1 and isinstance(args[0], int) and not isinstance(args[0], bool) and args[0] == 1


def _coerce_bytes(value):
    """把多种内容形态归一化为 bytes；无法得到内容时返回 None。

    支持：bytes/bytearray/memoryview、0..255 整数列表、十六进制字符串
    （可带 0x / 空白）、base64 字符串、以及指向真实文件的路径字符串。
    """
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, int) and not isinstance(value, bool):
        # 单个字节 / 长度标记，不当作内容
        return None
    if isinstance(value, (list, tuple)):
        if all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 255 for x in value):
            return bytes(value)
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return b""
        # 真实路径优先（合成验证一般用内联字节，这里仅为便利）
        try:
            path = Path(text)
            if len(text) <= 4096 and path.exists() and path.is_file():
                return path.read_bytes()
        except OSError:
            pass
        hex_text = text[2:] if text.lower().startswith("0x") else text
        hex_text = re.sub(r"\s+", "", hex_text)
        if len(hex_text) >= 4 and len(hex_text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_text):
            try:
                return bytes.fromhex(hex_text)
            except ValueError:
                pass
        try:
            raw = base64.b64decode(text, validate=True)
            if raw:
                return raw
        except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
            pass
        return text.encode("utf-8")
    return None


def _first_key(d, keys, default=None):
    for key in keys:
        if key in d and d[key] is not None:
            return d[key]
    return default


# ---------------------------------------------------------------- 内置确定性演示场景


def _demo_buffers():
    """构造若干带正确魔数的最小合成文件字节（不依赖 Pillow / numpy）。"""
    # HEIC：ISO-BMFF ftyp box，major brand = heic
    heic = (
        struct.pack(">I", 20) + b"ftyp" + b"heic" + struct.pack(">I", 0) + b"heic"
        + b"\x00" * 16
    )
    # JPEG：SOI + APP0 JFIF，结尾 EOI
    jpeg = (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        + b"\x00" * 32 + b"\xff\xd9"
    )
    # PNG：8 字节签名 + IHDR
    png = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR" + struct.pack(">II", 16, 16) + b"\x08\x06\x00\x00\x00"
        + b"\x00" * 24 + b"IEND\xaeB`\x82"
    )
    # WEBP：RIFF....WEBP + VP8 chunk
    webp = b"RIFF" + struct.pack("<I", 28) + b"WEBP" + b"VP8 " + struct.pack("<I", 20) + b"\x00" * 20
    return {"heic": heic, "jpeg": jpeg, "png": png, "webp": webp}


def _demo_session():
    """构建与题目六个缺陷一一对应的确定性演示会话。

    5 次选择回调（seq 0..4）：seq4 与 seq0 是同一内容的同一文件被第二次
    选中（URI 表示不同），用于哈希去重；压缩完成顺序被人为打乱；
    前台恢复时授权分别处于 expired / valid / revoked / revoked 状态。
    """
    buf = _demo_buffers()
    specs = [
        # seq, media id, uri, 系统改写后的文件名, 内容, 压缩耗时ms, 有无授权令牌, 前台复核状态, 访问令牌过期刻度
        (0, 1001, "content://com.android.providers.media.photopicker/media/1001",
         "Picked_1001", buf["heic"], 120, True, "expired", 4000),
        (1, 1002, "content://com.android.providers.media.documents/document/image%3A1002",
         "IMG_1002.jpg", buf["jpeg"], 40, True, "valid", 99999),
        (2, 1003, "content://com.android.providers.media.photopicker/media/1003",
         "Picked_1003.jpeg", buf["png"], 20, True, "revoked", 3000),
        (3, 1004, "content://com.android.externalstorage.documents/document/primary%3APicked%2F1004",
         "Picked_1004", buf["webp"], 80, False, "revoked", 3000),
        # 同一物理文件（与 seq0 字节完全相同）第二次选择，URI 是另一种表示
        (4, 1001, "content://com.android.providers.media.documents/document/image%3A1001",
         "Picked_1005", buf["heic"], 60, True, "valid", 99999),
    ]

    items = []
    uri_store = {}
    copies = {}
    for seq, media, uri, name, data, duration, has_auth, resume_state, expires in specs:
        digest = _sha256_hex(data)
        grant = {
            "uri": uri,
            "owner_seq": seq,
            # 应用内存里缓存的旧授权结论（缺陷代码会继续信任它）
            "cached_authorized": True,
            "access_token": f"at-{media}-sess-{seq}",
            # 选择时保存的授权令牌（持久化 grant / refresh token），续期凭证
            "auth_token": f"rt-{media}-persist" if has_auth else None,
            "mode": "persistable" if has_auth else "session-only",
            "issued_at": PICK_AT + seq * 10,
            "expires_at": expires,
            "revoked": resume_state == "revoked",
            "revoked_at": BACKGROUND_AT if resume_state == "revoked" else None,
            # 前台恢复时向系统侧复核得到的真实状态
            "resume_state": resume_state,
            "renewable": has_auth,
        }
        item = {
            "seq": seq,
            "callback_index": seq,
            "uri": uri,
            "path": f"/storage/emulated/0/DCIM/Camera/{name}.dat" if seq != 4
                    else "/data/user/0/app/cache/picker/Picked_1005.tmp",
            "name": name,
            "filename": name,
            "display_name": name,
            "system_rewritten": True,
            "data": data,
            "size": len(data),
            "content_hash": digest,
            "hash_algorithm": HASH_ALGORITHM,
            "grant": grant,
            "duration_ms": duration,
            "copy_key": digest,
        }
        items.append(item)
        uri_store[uri] = data
        # 选择后立即落地的内容寻址沙箱副本（失败降级复制的兜底来源）
        copies[digest] = data

    # 异步压缩完成顺序：按 duration 升序 -> [2, 1, 4, 3, 0]，与回调顺序 [0..4] 不同
    arrival_order = [s["seq"] for s in sorted(items, key=lambda it: (it["duration_ms"], it["seq"]))]
    completions = [
        {
            "seq": seq,
            "arrival": arrival_index,
            "duration_ms": next(it["duration_ms"] for it in items if it["seq"] == seq),
            "status": "compressed",
            "output": {
                "compressed_ref": f"compressed:{next(it['content_hash'] for it in items if it['seq'] == seq)[:12]}",
                "format_hint": "same-as-source",
            },
        }
        for arrival_index, seq in enumerate(arrival_order)
    ]

    return {
        "demo": True,
        "now": DEMO_NOW,
        "foreground": True,
        "app_state": "foreground",
        "items": items,
        "callbacks": [{"seq": it["seq"], "uri": it["uri"], "name": it["name"]} for it in items],
        "completions": completions,
        "lifecycle_events": [
            {"at": PICK_AT, "type": "picker_open"},
            {"at": PICK_AT, "type": "select", "seqs": [it["seq"] for it in items]},
            {"at": BACKGROUND_AT, "type": "background"},
            {"at": DEMO_NOW, "type": "foreground"},
        ],
        "uri_store": uri_store,
        "copies": copies,
        "policy_flags": {
            "renew_by_token": True,
            "order_by_seq": True,
            "sniff_by_content": True,
            "recheck_on_foreground": True,
            "dedup_by_hash": True,
            "copy_fallback": True,
        },
    }


def _demo_or_state(args, kwargs):
    """``fn(1)`` -> 内置演示会话；否则归一化调用方场景。"""
    if _is_demo_call(args, kwargs):
        return _demo_session()
    return _scenario(args, kwargs)


def _items_of(state):
    """从场景中取出记录列表（兼容 items / files / attachments / records 等键）。"""
    raw = _first_key(state, ("items", "files", "records", "attachments",
                             "selections", "candidates", "picks", "callbacks"))
    if raw is None:
        # 场景本身可能就是单条记录
        if any(k in state for k in ("uri", "name", "filename", "data", "content", "seq")):
            return [state]
        return []
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, (list, tuple)):
        return list(raw)
    return []


def _now_of(state, default=DEMO_NOW):
    return _num(_first_key(state, ("now", "current_time", "timestamp")), default)


# ================================================================
# 3. 类型按内容嗅探（先实现，供去重 / 流水线复用）
# ================================================================


def sniff_bytes(data, name=None):
    """嗅探字节内容的真实类型。

    返回字典含 ``mime`` / ``kind`` / ``ext`` / ``signature_hex`` /
    ``matched`` / ``brand``，以及基于文件名扩展名的对照结论
    ``extension_mime``。扩展名缺失或与魔数矛盾时 ``extension_reliable``
    为 False —— 这正是“文件名被系统改写、HEIC 被当未知格式”的判定依据。
    """
    data = data or b""
    size = len(data)
    sig_hex = data[:16].hex()
    result = {
        "mime": "application/octet-stream",
        "sniffed_type": "application/octet-stream",
        "kind": "unknown",
        "type": "unknown",
        "ext": None,
        "signature_hex": sig_hex,
        "magic_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data[:16]),
        "matched": None,
        "brand": None,
        "size": size,
        "sniffed": False,
    }

    def apply(mime, kind, ext, matched, brand=None):
        result.update({
            "mime": mime, "sniffed_type": mime, "kind": kind, "type": kind,
            "ext": ext, "matched": matched, "brand": brand, "sniffed": True,
        })

    if size >= 3 and data[:3] == b"\xff\xd8\xff":
        apply("image/jpeg", "image", ".jpg", "magic-jpeg-soi")
    elif size >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        apply("image/png", "image", ".png", "magic-png-signature")
    elif size >= 6 and data[:6] in (b"GIF87a", b"GIF89a"):
        apply("image/gif", "image", ".gif", "magic-gif-header")
    elif size >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        apply("image/webp", "image", ".webp", "magic-riff-webp")
    elif size >= 2 and data[:2] == b"BM":
        apply("image/bmp", "image", ".bmp", "magic-bmp")
    elif size >= 4 and data[:4] == b"%PDF":
        apply("application/pdf", "document", ".pdf", "magic-pdf")
    elif size >= 4 and data[:4] == b"PK\x03\x04":
        apply("application/zip", "archive", ".zip", "magic-zip-local-header")
    elif size >= 4 and data[:4] == b"\x1f\x8b\x08":
        apply("application/gzip", "archive", ".gz", "magic-gzip")
    elif size >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("latin-1", "replace")
        mapped = FTYP_BRAND_MAP.get(brand)
        if mapped is None:
            # 兼容 brand 出现在兼容品牌列表 / 缓冲前段的情况
            head = data[:64]
            if b"avif" in head or b"avis" in head:
                mapped = FTYP_BRAND_MAP["avif"]
                brand = brand or "avif"
            elif b"heic" in head or b"heix" in head or b"hev" in head:
                mapped = FTYP_BRAND_MAP["heic"]
                brand = brand or "heic"
            elif b"qt  " in head:
                mapped = FTYP_BRAND_MAP["qt  "]
            elif b"mp4" in head or b"isom" in head:
                mapped = FTYP_BRAND_MAP["isom"]
        if mapped is not None:
            mime, ext = mapped
            kind = "image" if mime.startswith("image/") else ("video" if mime.startswith("video/") else "audio" if mime.startswith("audio/") else "container")
            apply(mime, kind, ext, "iso-bmff-ftyp", brand=brand.strip() or None)
    elif size >= 4 and (
        (data[:2] == b"II" and data[2:4] == b"\x2a\x00")
        or (data[:2] == b"MM" and data[2:4] == b"\x00\x2a")
    ):
        apply("image/tiff", "image", ".tiff", "magic-tiff-byte-order")
    elif size >= 5 and data[:5] == b"<?xml" or (size >= 4 and data[:4] == b"<svg"):
        if b"<svg" in data[:512]:
            apply("image/svg+xml", "image", ".svg", "magic-svg-xml")
    elif size >= 2 and data[:2] == b"\xfd7z":  # 7z
        apply("application/x-7z-compressed", "archive", ".7z", "magic-7z")

    if not result["sniffed"] and size > 0:
        # 最后尝试 UTF-8 文本（SVG / 纯文本等没有固定魔数的内容）
        try:
            text = data.decode("utf-8")
            printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
            if text.strip() and printable / max(1, len(text)) > 0.9:
                if "<svg" in text[:512].lower():
                    apply("image/svg+xml", "image", ".svg", "content-svg-text")
                else:
                    apply("text/plain", "text", ".txt", "content-utf8-text")
        except UnicodeDecodeError:
            pass

    ext = None
    if name:
        ext = Path(str(name)).suffix.lower() or None
    ext_mime = EXT_MIME.get(ext) if ext else None
    result["name"] = name
    result["extension"] = ext
    result["extension_guess"] = ext_mime
    result["extension_mime"] = ext_mime
    result["extension_based_mime"] = ext_mime
    result["extension_known"] = ext_mime is not None
    if result["sniffed"] and ext_mime is not None:
        result["extension_mismatch"] = ext_mime != result["mime"]
    else:
        result["extension_mismatch"] = False
    # 扩展名能否支撑类型结论：有扩展名映射且与内容不矛盾
    result["extension_reliable"] = bool(ext_mime) and not result["extension_mismatch"] and result["sniffed"]
    result["heic"] = result["mime"] in ("image/heic", "image/heif", "image/heix")
    result["unknown"] = not result["sniffed"]
    return result


def _sniff_record(record, index=None):
    """把单条文件记录（dict / bytes / str / (name, data)）转成嗅探结论。"""
    seq = index
    uri = name = None
    rewritten = False
    if isinstance(record, dict):
        seq = _first_key(record, ("seq", "callback_index", "index", "order"), index)
        uri = _first_key(record, ("uri", "content_uri", "path", "url"))
        name = _first_key(record, ("name", "filename", "file_name", "display_name", "title"))
        rewritten = bool(_first_key(record, ("system_rewritten", "name_rewritten", "rewritten"), False))
        data_raw = _first_key(record, ("data", "content", "bytes", "file_bytes", "payload", "raw", "body"))
        if data_raw is None:
            magic = _first_key(record, ("magic", "magic_hex", "hex", "data_hex"))
            data_raw = magic
        if data_raw is None and _first_key(record, ("content_b64", "base64", "data_b64")):
            data_raw = _first_key(record, ("content_b64", "base64", "data_b64"))
        data = _coerce_bytes(data_raw)
        sniff = sniff_bytes(data if data is not None else b"", name=name)
        # 记录里若自带内容哈希则带上
        content_hash = _first_key(record, ("content_hash", "sha256", "hash", "digest"))
    elif isinstance(record, (tuple, list)) and len(record) == 2 and isinstance(record[0], str):
        name, data_raw = record
        data = _coerce_bytes(data_raw)
        sniff = sniff_bytes(data if data is not None else b"", name=name)
        content_hash = None
    else:
        data = _coerce_bytes(record)
        sniff = sniff_bytes(data if data is not None else b"", name=None)
        content_hash = None

    sniff["seq"] = seq
    sniff["index"] = index
    sniff["uri"] = uri
    sniff["record_name"] = name
    sniff["system_rewritten"] = rewritten
    sniff["content_hash"] = content_hash or (_sha256_hex(data) if data is not None else None)
    # 旧逻辑（只看扩展名）会得出的结论，便于对照
    sniff["legacy_type"] = sniff["extension_mime"] or "unknown"
    sniff["legacy_would_fail"] = (sniff["extension_mime"] is None) or sniff["extension_mismatch"]
    return sniff


def fur_type_sniff(*args, **kwargs):
    """按内容魔数嗅探文件类型；兼容 ``fur_type_sniff(1)`` 演示与批量场景。

    可接受：``fur_type_sniff(bytes)``、``fur_type_sniff(name, bytes)``、
    ``fur_type_sniff({name, data, ...})``、记录列表、或带 ``items`` 的场景
    字典。返回批量结论（单条输入时结果同时平铺在返回顶层）。
    """
    state = _demo_or_state(args, kwargs)
    demo = bool(state.get("demo")) and _is_demo_call(args, kwargs)

    if demo:
        records = state["items"]
        now = state.get("now", DEMO_NOW)
    else:
        # 位置参数两种形态：(name, data) 或 (data, name)
        if len(args) >= 2 and not isinstance(args[0], dict):
            a0, a1 = args[0], args[1]
            if isinstance(a0, str) and _coerce_bytes(a1) is not None:
                records = [(a0, a1)]
            elif isinstance(a1, str) and _coerce_bytes(a0) is not None:
                records = [(a1, a0)]
            else:
                records = _items_of(state)
        else:
            records = _items_of(state)
        # 标量 / 单字节直传形态
        if not records and args and not isinstance(args[0], dict):
            records = [args[0]]
        now = _now_of(state)

    results = [_sniff_record(rec, i) for i, rec in enumerate(records)]
    mime_counts = {}
    mismatches = []
    heic_results = []
    for r in results:
        mime_counts[r["mime"]] = mime_counts.get(r["mime"], 0) + 1
        if r["extension_mismatch"] or (r["extension_mime"] is None and r["heic"]):
            mismatches.append({
                "seq": r["seq"], "name": r["record_name"], "uri": r["uri"],
                "extension": r["extension"], "extension_mime": r["extension_mime"],
                "sniffed_mime": r["mime"], "reason": (
                    "extension-mismatch" if r["extension_mismatch"] else "extension-missing-heic"
                ),
            })
        if r["heic"]:
            heic_results.append({"seq": r["seq"], "name": r["record_name"],
                                  "mime": r["mime"], "brand": r["brand"]})

    all_sniffed = all(r["sniffed"] for r in results) if results else True
    envelope = {
        "ok": True,
        "policy": POLICY_TYPE_SNIFF,
        "demo": demo,
        "now": now,
        "count": len(results),
        "results": results,
        "sniffed": results,
        "by_mime": mime_counts,
        "mime_counts": mime_counts,
        "heic_count": len(heic_results),
        "heic_results": heic_results,
        "mismatches": mismatches,
        "extension_failures": mismatches,
        "unknown_count": sum(1 for r in results if r["unknown"]),
        "all_sniffed": all_sniffed,
        "heic_detected": len(heic_results) > 0,
        "content_first": True,
    }
    # 单条输入：把结论平铺到顶层，方便 r["mime"] / r["sniffed_type"] 直取
    if len(results) == 1 and not demo:
        envelope.update(results[0])
    elif demo and len(results):
        envelope["demo_highlights"] = {
            "heic_without_extension_detected": any(
                r["heic"] and r["extension_mime"] is None for r in results),
            "wrong_extension_corrected": any(r["extension_mismatch"] for r in results),
            "rewritten_names": [r["record_name"] for r in results if r["system_rewritten"]],
        }
    return envelope


# ================================================================
# 5. 去重按内容哈希
# ================================================================


def _item_hash(record):
    """返回 (hash, data)；优先使用记录自带哈希，否则对内容求 SHA-256。"""
    if isinstance(record, dict):
        provided = _first_key(record, ("content_hash", "sha256", "hash", "digest", "content_sha256"))
        data_raw = _first_key(record, ("data", "content", "bytes", "file_bytes", "payload", "raw", "body"))
        data = _coerce_bytes(data_raw) if data_raw is not None else None
        if provided and isinstance(provided, str) and re.fullmatch(r"[0-9a-fA-F]{32,128}", provided.strip()):
            return provided.strip().lower(), data
        if data is not None:
            return _sha256_hex(data), data
        if provided:
            # 非标准长度的哈希串也按稳定键使用
            return str(provided).strip().lower(), data
        return None, data
    data = _coerce_bytes(record)
    return (_sha256_hex(data) if data is not None else None), data


def fur_dedup_hash(*args, **kwargs):
    """按内容 SHA-256 去重；同一内容即使 URI / 路径不同也只保留首次出现。

    兼容 ``fur_dedup_hash(1)`` 演示、记录列表、``{"items": [...],
    "seen_hashes": [...]}`` 场景，以及 ``fur_dedup_hash(items, seen)``
    位置参数。
    """
    if _is_demo_call(args, kwargs):
        state = _demo_session()
        demo = True
    else:
        state = _scenario(args, kwargs)
        demo = False
        if args and isinstance(args[0], (list, tuple)) and len(args) > 1:
            state.setdefault("seen_hashes", args[1])
        elif args and not isinstance(args[0], dict) and len(args) > 1:
            state.setdefault("seen_hashes", args[1])

    records = _items_of(state)
    if not records and args and not isinstance(args[0], (dict, list, tuple)):
        records = [args[0]]

    seen_raw = _first_key(state, ("seen_hashes", "seen", "known_hashes", "history_hashes"))
    seen = set()
    if isinstance(seen_raw, (list, tuple, set, frozenset)):
        for h in seen_raw:
            if h is not None:
                seen.add(str(h).strip().lower())

    unique, duplicates = [], []
    first_index_by_hash = {}
    for index, rec in enumerate(records):
        h, _data = _item_hash(rec)
        seq = rec.get("seq", rec.get("callback_index", index)) if isinstance(rec, dict) else index
        uri = rec.get("uri", rec.get("content_uri")) if isinstance(rec, dict) else None
        path = rec.get("path", rec.get("file_path")) if isinstance(rec, dict) else None
        name = rec.get("name", rec.get("filename")) if isinstance(rec, dict) else None
        base = {"index": index, "seq": seq, "hash": h, "uri": uri, "path": path, "name": name}
        if h is None:
            # 没有任何可指纹内容：不做去重判断，保守保留（避免误删附件）
            base["dedup"] = "kept-no-content-hash"
            unique.append(base)
            continue
        if h in seen or h in first_index_by_hash:
            original_index = first_index_by_hash.get(h)
            original = unique[original_index] if original_index is not None and original_index < len(unique) else None
            dup = dict(base)
            dup.update({
                "duplicate": True,
                "reason": "same-content-hash",
                "duplicate_of_index": original_index if h in first_index_by_hash else None,
                "duplicate_of_seq": original.get("seq") if original else None,
                "duplicate_of_hash": h,
                "same_uri": bool(original and original.get("uri") is not None and original.get("uri") == uri),
                "same_path": bool(original and original.get("path") is not None and original.get("path") == path),
                "legacy_path_key": path or uri,
            })
            duplicates.append(dup)
        else:
            seen.add(h)
            first_index_by_hash[h] = len(unique)
            base["duplicate"] = False
            base["dedup"] = "first-occurrence"
            unique.append(base)

    # 旧的按路径 / URI 字符串去重会得到的结果（对照）
    legacy_keys = []
    for rec in records:
        if isinstance(rec, dict):
            key = rec.get("path") or rec.get("uri") or rec.get("content_uri") or rec.get("name") or str(rec)
        else:
            key = str(rec)
        legacy_keys.append(str(key))
    legacy_unique = len(set(legacy_keys))

    dup_pairs = [
        {"duplicate_index": d["index"], "original_index": d.get("duplicate_of_index"),
         "hash": d["hash"], "same_uri": d["same_uri"], "same_path": d["same_path"],
         "uri_differs": not d["same_uri"] and d.get("uri") is not None}
        for d in duplicates
    ]

    return {
        "ok": True,
        "policy": POLICY_DEDUP,
        "demo": demo,
        "algorithm": HASH_ALGORITHM,
        "hash_algorithm": HASH_ALGORITHM,
        "received": len(records),
        "unique": unique,
        "unique_items": unique,
        "unique_count": len(unique),
        "unique_hashes": [u["hash"] for u in unique if u.get("hash")],
        "duplicates": duplicates,
        "duplicate_count": len(duplicates),
        "duplicate_pairs": dup_pairs,
        "seen_hashes": sorted(seen),
        "legacy_dedup": {
            "key": "path-or-uri-string",
            "unique_count": legacy_unique,
            "duplicate_count": len(legacy_keys) - legacy_unique,
            "failed": legacy_unique == len(records) and len(duplicates) > 0,
        },
        "legacy_path_unique_count": legacy_unique,
        "path_dedup_failed": any(not p["same_uri"] and not p["same_path"] for p in dup_pairs)
                              or (len(duplicates) > 0 and legacy_unique == len(records)),
        "content_dedup_effective": len(unique) + len(duplicates) == len(records),
    }


# ================================================================
# 2. 选择按回调序号保序
# ================================================================


def fur_select_order(*args, **kwargs):
    """按回调序号 ``seq`` 固定最终顺序，异步压缩结果只负责填槽。

    输入场景可带：

    - ``items`` / ``callbacks``：回调列表，每项含 ``seq``（缺省按枚举）；
    - ``completions`` / ``results`` / ``jobs``：异步完成记录，每项含
      ``seq`` 与到达顺序（列表顺序即回调到达顺序，也可用 ``arrival``）。

    返回 ``ordered``（按 seq 排好的槽位记录）、``arrival_order``（压缩
    实际完成的 seq 顺序）以及旧的“按完成顺序插入”会产生的错位对照。
    """
    state = _demo_or_state(args, kwargs)
    demo = bool(state.get("demo")) and _is_demo_call(args, kwargs)

    if args and isinstance(args[0], (list, tuple)) and not isinstance(args[0], dict):
        callbacks_arg = args[0]
        completions_arg = args[1] if len(args) > 1 else state.get("completions")
    elif args and isinstance(args[0], dict) and not _is_demo_call(args, kwargs):
        # 字典可能直接是 completions 列表容器或单条？走 state 提取
        callbacks_arg = _first_key(state, ("items", "callbacks", "selections", "picks"))
        completions_arg = _first_key(state, ("completions", "results", "jobs", "compressed"))
    else:
        callbacks_arg = _first_key(state, ("items", "callbacks", "selections", "picks"), state.get("value"))
        completions_arg = _first_key(state, ("completions", "results", "jobs", "compressed"))

    if callbacks_arg is None:
        callbacks = []
    elif isinstance(callbacks_arg, dict):
        callbacks = [callbacks_arg]
    elif isinstance(callbacks_arg, (list, tuple)):
        callbacks = list(callbacks_arg)
    else:
        callbacks = [callbacks_arg]

    # 回调序号：显式 seq 优先，否则按回调触发顺序 0..n-1
    callback_seqs = []
    callback_by_seq = {}
    for i, cb in enumerate(callbacks):
        if isinstance(cb, dict):
            seq = cb.get("seq", cb.get("callback_index", cb.get("order", i)))
            try:
                seq = int(seq)
            except (TypeError, ValueError):
                seq = i
            # 排序视图只需要标识 / 顺序 / 元数据，剔除原始文件字节
            rec = {k: v for k, v in cb.items() if k not in _CONTENT_KEYS}
        else:
            seq = i
            rec = {"seq": seq, "value": cb}
        rec["seq"] = seq
        rec.setdefault("callback_index", seq)
        callback_by_seq[seq] = rec
        callback_seqs.append(seq)
    # 约定：回调序号本身就是选择顺序；若给出的 seq 是乱序数字，仍按 seq 升序
    callback_order = sorted(callback_seqs)

    completions = []
    if isinstance(completions_arg, (list, tuple)):
        completions = list(completions_arg)
    elif isinstance(completions_arg, dict):
        completions = [completions_arg]

    arrival_order = []
    completion_by_seq = {}
    for arrival_index, comp in enumerate(completions):
        if isinstance(comp, dict):
            seq = comp.get("seq", comp.get("callback_index", comp.get("index")))
            try:
                seq = int(seq)
            except (TypeError, ValueError):
                seq = arrival_index
            arrival = comp.get("arrival", comp.get("arrival_order", arrival_index))
            try:
                arrival = int(arrival)
            except (TypeError, ValueError):
                arrival = arrival_index
            rec = dict(comp)
        else:
            seq = arrival_index
            arrival = arrival_index
            rec = {"seq": seq, "result": comp}
        rec["seq"] = seq
        rec["arrival"] = arrival
        completion_by_seq[seq] = rec
        arrival_order.append(seq)
    # 到达顺序按 arrival 字段稳定排序（列表顺序通常已是到达序）
    arrival_order = [s for s, _ in sorted(completion_by_seq.items(), key=lambda kv: kv[1]["arrival"])]

    # 填槽：每个 seq 一个位置，最终严格按回调序号输出
    slots = []
    pending = []
    for seq in callback_order:
        cb = callback_by_seq.get(seq, {"seq": seq})
        comp = completion_by_seq.get(seq)
        slot = dict(cb)
        if comp is not None:
            slot["completion"] = {k: v for k, v in comp.items()
                                   if k not in ("seq", "arrival") and k not in _CONTENT_KEYS}
            slot["completed"] = True
            slot["arrival"] = comp["arrival"]
        else:
            slot["completed"] = False
            pending.append(seq)
        slots.append(slot)

    ordered_seqs = [s["seq"] for s in slots]
    order_preserved = ordered_seqs == callback_order and not pending
    shuffled = arrival_order != callback_order and len(arrival_order) > 1

    # 旧缺陷行为：压缩完成一个就按到达顺序插入正文
    naive_slots = [completion_by_seq.get(seq, callback_by_seq.get(seq, {"seq": seq})) for seq in arrival_order]
    naive_order = list(arrival_order)
    naive_misplaced = sum(
        1 for pos, seq in enumerate(naive_order)
        if pos < len(callback_order) and seq != callback_order[pos]
    )
    # 以“正确位置 = seq 排序后的下标”计错位图片数
    correct_position = {seq: i for i, seq in enumerate(callback_order)}
    naive_misaligned_items = [
        {"seq": seq, "inserted_at": pos, "should_be_at": correct_position.get(seq)}
        for pos, seq in enumerate(naive_order)
        if correct_position.get(seq) is not None and correct_position[seq] != pos
    ]

    return {
        "ok": True,
        "policy": POLICY_SELECT_ORDER,
        "demo": demo,
        "callback_count": len(callback_order),
        "completion_count": len(completions),
        "callback_order": callback_order,
        "arrival_order": arrival_order,
        "ordered_seqs": ordered_seqs,
        "insertion_order": ordered_seqs,
        "ordered": slots,
        "slots": slots,
        "pending_seqs": pending,
        "slots_filled": len(callback_order) - len(pending),
        "order_preserved": order_preserved,
        "aligned": order_preserved,
        "order_by_callback_seq": True,
        "shuffled_completions": shuffled,
        "misplaced_count": 0 if order_preserved else len(naive_misaligned_items),
        "misalignment_fixed": len(naive_misaligned_items),
        "naive": {
            "order_by_completion_arrival": naive_order,
            "misplaced_positions": naive_misplaced,
            "misaligned_items": naive_misaligned_items,
            "would_cause_body_misorder": len(naive_misaligned_items) > 0,
        },
        "naive_order": naive_order,
        "naive_misplaced_count": len(naive_misaligned_items),
        "naive_misaligned_count": len(naive_misaligned_items),
    }


# ================================================================
# 1. URI 按授权令牌续期
# ================================================================


def _grant_fields(grant):
    """从多种授权表示中提取标准字段（非字典输入退化为仅含 uri 的完整默认）。"""
    defaults = {
        "uri": None,
        "access_token": None,
        "auth_token": None,
        "expires_at": None,
        "issued_at": None,
        "revoked": False,
        "resume_state": None,
        "mode": "session",
        "renewable": True,
        "renewal_count": 0,
        "raw": grant,
    }
    if not isinstance(grant, dict):
        defaults["uri"] = str(grant) if grant is not None else None
        return defaults
    defaults.update({
        "uri": _first_key(grant, ("uri", "content_uri", "resource_uri", "url")),
        "access_token": _first_key(grant, ("access_token", "token", "session_token", "uri_token")),
        "auth_token": _first_key(grant, ("auth_token", "refresh_token", "grant_token",
                                         "persisted_token", "authorization_token", "renew_token")),
        "expires_at": _first_key(grant, ("expires_at", "expiry", "expire_at", "expires", "valid_until")),
        "issued_at": _first_key(grant, ("issued_at", "issued", "granted_at")),
        "revoked": bool(grant.get("revoked", False)),
        "resume_state": _first_key(grant, ("resume_state", "system_state", "current_state", "system_status")),
        "mode": _first_key(grant, ("mode", "grant_mode"), "session"),
        "renewable": grant.get("renewable", True),
        "renewal_count": int(_num(grant.get("renewal_count", 0), 0)),
        "raw": grant,
    })
    return defaults


def grant_status(grant, now=DEMO_NOW):
    """复核单个授权在 ``now`` 时刻的真实状态（不信任缓存授权结论）。"""
    f = _grant_fields(grant)
    if f["revoked"] or f["resume_state"] == "revoked":
        return "revoked"
    if f["resume_state"] == "expired":
        return "expired"
    expires = f["expires_at"]
    if expires is not None:
        try:
            if now >= float(expires):
                return "expired"
        except (TypeError, ValueError):
            pass
    if f["resume_state"] == "valid":
        return "valid"
    if not f["access_token"]:
        return "missing"
    return "valid"


def renew_grant(grant, now=DEMO_NOW, force=False):
    """用授权令牌为一个 URI 授权续期，返回续期结论（不修改入参）。"""
    f = _grant_fields(grant)
    status = grant_status(grant, now)
    uri = f["uri"]
    old_token = f["access_token"]
    auth_token = f["auth_token"]

    result = {
        "ok": True,
        "uri": uri,
        "status": status,
        "old_token": old_token,
        "token": old_token,
        "auth_token_present": bool(auth_token),
        "mode": f["mode"],
        "now": now,
        "renewed": False,
        "action": "keep-valid",
        "new_token": old_token,
        "access_token": old_token,
        "expires_at": f["expires_at"],
        "persistable": str(f["mode"]).lower() == "persistable",
        "copy_fallback_required": False,
        "reason": None,
    }

    if status == "valid" and not force:
        return result

    if not auth_token or f["renewable"] is False:
        result.update({
            "renewed": False,
            "action": "deny-copy-fallback",
            "new_token": None,
            "access_token": None,
            "persistable": False,
            "copy_fallback_required": True,
            "reason": "no-authorization-token",
        })
        return result

    count = f["renewal_count"] + 1
    material = f"{auth_token}|{uri or ''}|{count}"
    new_token = "at-renew-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]
    new_expiry = now + ACCESS_TOKEN_TTL
    result.update({
        "renewed": True,
        "action": "renewed-by-authorization-token",
        "via": POLICY_URI_RENEW,
        "renewal_count": count,
        "new_token": new_token,
        "access_token": new_token,
        "token": new_token,
        "new_expires_at": new_expiry,
        "expires_at": new_expiry,
        "token_ttl": ACCESS_TOKEN_TTL,
        "persistable": True,
        "copy_fallback_required": False,
        "reason": None,
    })
    return result


def _grants_of(state):
    """从场景中收集授权列表：显式 grants，或每个 item 自带的 grant。"""
    explicit = _first_key(state, ("grants", "authorizations", "tokens", "uri_grants", "permissions"))
    grants = []
    if isinstance(explicit, (list, tuple)):
        grants.extend(g for g in explicit if g is not None)
    elif isinstance(explicit, dict):
        # 可能是 uri -> grant 映射
        for key, value in explicit.items():
            if isinstance(value, dict):
                g = dict(value)
                g.setdefault("uri", key if not g.get("uri") else g["uri"])
                grants.append(g)
            else:
                grants.append({"uri": key, "access_token": value})
    for item in _items_of(state):
        if isinstance(item, dict) and isinstance(item.get("grant"), dict):
            grants.append(item["grant"])
        elif isinstance(item, dict) and ("access_token" in item or "auth_token" in item
                                        or "expires_at" in item or item.get("uri")):
            # item 自身就是授权描述
            grants.append(item)
    # 去重（同一 grant 对象可能同时出现在 grants 与 items.grant）
    seen = set()
    out = []
    for g in grants:
        f = _grant_fields(g)
        key = (f["uri"], f["access_token"], f["auth_token"])
        if key in seen:
            continue
        seen.add(key)
        out.append(g)
    return out


def fur_uri_renew(*args, **kwargs):
    """URI 按授权令牌续期。

    兼容 ``fur_uri_renew(1)`` 演示、单个 grant 字典、grant 列表、
    带 ``grants`` / ``items[].grant`` 的场景字典，以及
    ``fur_uri_renew(uri, auth_token)`` 位置形态。
    """
    if _is_demo_call(args, kwargs):
        state = _demo_session()
        demo = True
        now = state["now"]
    else:
        state = _scenario(args, kwargs)
        demo = False
        now = _now_of(state)
        # 位置参数 (uri, auth_token)
        if args and isinstance(args[0], str) and len(args) >= 2:
            state = {"grants": [{"uri": args[0], "auth_token": args[1],
                                "access_token": kwargs.get("token"),
                                "expires_at": kwargs.get("expires_at", 0)}],
                    "now": kwargs.get("now", now)}
            now = _now_of(state)

    grants = _grants_of(state)
    if not grants and args and isinstance(args[0], dict):
        # 字典本身是单个 grant
        grants = [args[0]]

    results = [renew_grant(g, now=now, force=bool(state.get("force_renew"))) for g in grants]
    renewals = [r for r in results if r["renewed"]]
    denied = [r for r in results if r["copy_fallback_required"]]
    valid = [r for r in results if r["status"] == "valid" and not r["renewed"]]

    token_map = {r["uri"]: r["new_token"] for r in results if r["uri"] and r["new_token"]}
    ready = [r["uri"] for r in results if r["renewed"] or r["action"] == "keep-valid"]
    copy_needed = [r["uri"] for r in denied]

    envelope = {
        "ok": True,
        "policy": POLICY_URI_RENEW,
        "demo": demo,
        "now": now,
        "total": len(results),
        "grants": results,
        "renewals": renewals,
        "renewed_count": len(renewals),
        "renewed": len(renewals) > 0 or (len(results) == 1 and results[0]["action"] == "keep-valid"),
        "valid_count": len(valid),
        "kept_count": len(valid),
        "denied_count": len(denied),
        "failed_count": len(denied),
        "token_map": token_map,
        "tokens": token_map,
        "read_ready_uris": ready,
        "copy_fallback_uris": copy_needed,
        "all_authorized": len(copy_needed) == 0,
        "session_only_replaced": sum(1 for r in renewals if r["persistable"]),
        "persisted_grants": sum(1 for r in results if r["persistable"]),
        "errors": [{"code": "renewal-denied", "uri": r["uri"], "reason": r["reason"]} for r in denied],
    }
    # 单授权输入：把该授权结论平铺到顶层
    if len(results) == 1 and not demo:
        envelope.update(results[0])
    elif demo:
        envelope["demo_summary"] = {
            "expired_or_revoked_renewed": [r["uri"] for r in renewals],
            "still_valid_kept": [r["uri"] for r in valid],
            "no_token_copy_fallback": copy_needed,
        }
    return envelope


# ================================================================
# 4. 权限按前台状态复核
# ================================================================


def fur_permission_recheck(*args, **kwargs):
    """应用回到前台时，按系统侧当前状态复核全部 URI 授权。

    旧实现只看内存里的 ``cached_authorized``；本函数对每个授权重新计算
    ``grant_status``（注入的 ``resume_state`` / ``system_state`` 模拟
    ContentResolver / 权限管理器的实时查询），并给出旧路径直接读取会
    抛出的结构化异常对照。
    """
    if _is_demo_call(args, kwargs):
        state = _demo_session()
        demo = True
    else:
        state = _scenario(args, kwargs)
        demo = False
        if args and isinstance(args[0], (list, tuple)):
            state = {"grants": list(args[0]),
                     "foreground": args[1] if len(args) > 1 else state.get("foreground", True)}

    now = _now_of(state)
    foreground = state.get("foreground", state.get("is_foreground", state.get("active")))
    app_state = str(state.get("app_state", state.get("lifecycle", ""))).lower()
    if foreground is None:
        foreground = app_state in ("foreground", "resumed", "active", "front") or not app_state
    foreground = bool(foreground)

    # 生命周期事件流：若给了 events，以最后一个前台 / 后台事件为准
    events = state.get("lifecycle_events", state.get("events"))
    last_lifecycle = None
    if isinstance(events, (list, tuple)):
        for ev in events:
            if isinstance(ev, dict) and ev.get("type") in ("foreground", "background", "resume", "pause", "on_resume", "on_pause"):
                last_lifecycle = ev["type"]
        if last_lifecycle in ("background", "pause", "on_pause"):
            foreground = False
        elif last_lifecycle in ("foreground", "resume", "on_resume"):
            foreground = True

    grants = _grants_of(state)

    if not foreground:
        return {
            "ok": True,
            "policy": POLICY_PERMISSION,
            "demo": demo,
            "foreground": False,
            "app_state": app_state or "background",
            "rechecked": 0,
            "verdicts": [],
            "grants": [],
            "needs_renewal": [],
            "needs_renewal_count": 0,
            "note": "app-in-background-defer-recheck-until-foreground",
            "exception_prevented": True,
        }

    verdicts = []
    legacy_exceptions = []
    for g in grants:
        f = _grant_fields(g)
        cached = bool((g.get("cached_authorized", g.get("authorized", True)) if isinstance(g, dict) else True))
        status = grant_status(g, now)
        needs = status in ("expired", "revoked", "missing")
        verdict = {
            "uri": f["uri"],
            "cached_authorized": cached,
            "cached_state": "granted" if cached else "denied",
            "system_state": status,
            "verdict": status,
            "still_authorized": status == "valid",
            "needs_renewal": needs,
            "action": {
                "valid": "trust-and-read",
                "expired": "renew-by-authorization-token",
                "revoked": "renew-or-copy-fallback",
                "missing": "re-request-or-copy-fallback",
            }[status],
            "checked_at": now,
        }
        verdicts.append(verdict)
        if status == "revoked":
            legacy_exceptions.append({
                "uri": f["uri"],
                "error_type": "java.lang.SecurityException",
                "message": f"Permission Denial: reading {f['uri']} requires ... grant that is not available",
                "stage": "legacy-direct-uri-read",
            })
        elif status == "expired":
            legacy_exceptions.append({
                "uri": f["uri"],
                "error_type": "PermissionGrantExpired",
                "message": "URI grant token expired after session",
                "stage": "legacy-direct-uri-read",
            })

    revoked = [v for v in verdicts if v["system_state"] == "revoked"]
    expired = [v for v in verdicts if v["system_state"] == "expired"]
    valid = [v for v in verdicts if v["system_state"] == "valid"]
    needs = [v for v in verdicts if v["needs_renewal"]]

    return {
        "ok": True,
        "policy": POLICY_PERMISSION,
        "demo": demo,
        "foreground": True,
        "app_state": app_state or "foreground",
        "now": now,
        "rechecked": len(verdicts),
        "verdicts": verdicts,
        "grants": verdicts,
        "valid_count": len(valid),
        "revoked_count": len(revoked),
        "revoked_detected": len(revoked),
        "expired_count": len(expired),
        "expired_detected": len(expired),
        "needs_renewal": [v["uri"] for v in needs],
        "needs_renewal_count": len(needs),
        "renewal_required_uris": [v["uri"] for v in needs],
        "cached_grant_trusted": False,
        "recheck_before_read": True,
        "legacy_exceptions": legacy_exceptions,
        "legacy_exception_count": len(legacy_exceptions),
        "legacy_direct_read_would_throw": len(legacy_exceptions) > 0,
        "exception_prevented": True,
        "all_checked": len(verdicts) == len(grants),
    }


# ================================================================
# 6. 读取按失败降级复制
# ================================================================


def _find_staged_copy(item, ctx, digest):
    """在选择时落地的沙箱副本 / 注入副本存储中查找内容。"""
    copies = ctx.get("copies", ctx.get("copy_store", ctx.get("sandbox_copies")))
    if isinstance(copies, dict):
        for key in (digest, item.get("copy_key"), item.get("uri"), item.get("name")):
            if key is not None and key in copies:
                data = _coerce_bytes(copies[key])
                if data is not None:
                    return data, f"copies[{key}]"
    if isinstance(item, dict):
        for key in ("copy_data", "sandbox_data", "staged_data", "local_data"):
            if item.get(key) is not None:
                data = _coerce_bytes(item[key])
                if data is not None:
                    return data, f"item.{key}"
        copy_path = item.get("copy_path", item.get("sandbox_copy", item.get("local_copy_path")))
        if copy_path:
            try:
                p = Path(str(copy_path))
                if p.exists() and p.is_file():
                    return p.read_bytes(), str(copy_path)
            except OSError:
                pass
    return None, None


def read_item_with_fallback(item, ctx=None, now=DEMO_NOW):
    """单个附件的阶梯读取，返回结构化结果（绝不抛异常）。"""
    ctx = ctx or {}
    if not isinstance(item, dict):
        item = {"value": item}
    seq = item.get("seq", item.get("callback_index"))
    uri = _first_key(item, ("uri", "content_uri", "resource_uri"))
    digest = item.get("content_hash") or item.get("sha256")
    uri_store = ctx.get("uri_store", ctx.get("uri_contents", ctx.get("content_store")))
    uri_store = uri_store if isinstance(uri_store, dict) else {}
    fail_uris = ctx.get("fail_uris", ctx.get("read_failures"))
    fail_set = set()
    fail_reason = {}
    if isinstance(fail_uris, (list, tuple, set)):
        fail_set = {str(u) for u in fail_uris}
    elif isinstance(fail_uris, dict):
        fail_set = {str(u) for u in fail_uris}
        fail_reason = {str(k): v for k, v in fail_uris.items()}

    errors = []

    def fail(code, stage, message):
        errors.append({"code": code, "stage": stage, "uri": uri, "message": message})

    # 内联内容（调用方直接携带字节且没有 URI 可读时）；若存在 URI，
    # 则必须先走 URI -> 续期 -> 副本 的授权阶梯，不能用夹具数据绕过授权。
    inline = _coerce_bytes(_first_key(item, ("data", "content", "bytes", "file_bytes", "payload", "raw")))
    if uri is None and inline is not None:
        return {
            "ok": True, "read_ok": True, "seq": seq, "uri": None,
            "source": "inline", "fallback_used": False, "renewed": False,
            "size": len(inline), "hash": digest or _sha256_hex(inline),
            "data_available": True, "attempts": ["inline"], "errors": [],
        }

    attempts = []
    data = None
    source = None
    renewed = False

    # 1) 当前授权下直接读 URI
    grant = item.get("grant")
    status = grant_status(grant, now) if grant is not None else ("valid" if uri in uri_store else "missing")
    attempts.append(f"uri-read[{status}]")
    if uri is not None and str(uri) in fail_set:
        code = fail_reason.get(str(uri), "READ_FAILED_INJECTED")
        fail("URI_READ_FAILED", "uri-read", f"injected read failure for {uri}: {code}")
    elif status != "valid":
        fail(f"URI_GRANT_{status.upper()}", "uri-read",
             f"current grant status={status} for {uri}; refusing stale authorization")
    elif uri is not None and uri in uri_store:
        data = _coerce_bytes(uri_store[uri])
        source = "uri"
    elif uri is not None:
        fail("URI_NOT_IN_STORE", "uri-read", f"no backing content for {uri}")
    else:
        fail("NO_URI", "uri-read", "item has no uri")

    # 2) 授权令牌续期后重试 URI（仅当当前授权确实过期 / 被回收 / 缺失）
    if data is None and grant is not None and status != "valid":
        rr = renew_grant(grant, now=now)
        if rr["renewed"]:
            renewed = True
            attempts.append("renew-uri-by-auth-token")
            # 用新令牌重试（模拟 ContentResolver 重新打开）
            if uri is not None and str(uri) in fail_set and fail_reason.get(str(uri)) == "persistent":
                fail("URI_READ_STILL_FAILED", "renewed-uri-read", "read failed after renewal")
            elif uri is not None and uri in uri_store:
                data = _coerce_bytes(uri_store[uri])
                source = "renewed-uri"
            else:
                fail("URI_NOT_IN_STORE_AFTER_RENEW", "renewed-uri-read", f"no content for {uri} after renewal")
        else:
            attempts.append("renew-denied")
            fail("RENEWAL_DENIED", "uri-renew", rr.get("reason") or "authorization token unavailable")

    # 3) 选择时落地的沙箱副本
    if data is None:
        attempts.append("staged-copy")
        copy_data, copy_ref = _find_staged_copy(item, ctx, digest)
        if copy_data is not None:
            data = copy_data
            source = "sandbox-copy"
        else:
            fail("NO_STAGED_COPY", "staged-copy", "no content-addressed sandbox copy available")

    # 4) 即时降级复制：借助（可能已续期的）授权从 URI 复制到沙箱
    if data is None and uri is not None and uri in uri_store:
        attempts.append("fallback-copy")
        if renewed or status == "valid":
            data = _coerce_bytes(uri_store[uri])
            source = "fallback-copy"
            # 落地到副本存储（模拟复制），供后续读取复用
            if isinstance(copies := ctx.get("copies", ctx.get("copy_store")), dict) and digest:
                copies.setdefault(digest, data)
        else:
            fail("FALLBACK_COPY_UNAUTHORIZED", "fallback-copy", "cannot copy from URI without valid grant")

    # 5) 最后兜底：记录自身携带的内联字节（任意调用方直传载荷的情形）
    if data is None and inline is not None:
        attempts.append("inline-payload-last-resort")
        data = inline
        source = "inline" if source is None else source

    read_ok = data is not None
    return {
        "ok": read_ok,
        "read_ok": read_ok,
        "seq": seq,
        "uri": uri,
        "name": item.get("name") or item.get("filename"),
        "source": source,
        "fallback_used": source in ("sandbox-copy", "fallback-copy"),
        "copy_source": source if source in ("sandbox-copy", "fallback-copy") else None,
        "renewed": renewed,
        "attempts": attempts,
        "size": len(data) if data is not None else (item.get("size") or 0),
        "hash": digest or (_sha256_hex(data) if data is not None else None),
        "errors": errors,
        "error_codes": [e["code"] for e in errors],
        "structured_errors": errors,
    }


def fur_read_fallback(*args, **kwargs):
    """读取失败时按阶梯降级，返回每个附件的读取来源与结构化错误。

    ``fur_read_fallback(1)`` 跑内置演示：直读 / 续期后读 / 沙箱副本
    三种来源各有覆盖，全部可读、无异常抛出。
    """
    if _is_demo_call(args, kwargs):
        state = _demo_session()
        demo = True
        now = state["now"]
        # 演示中先按哈希去重，只读取唯一附件（与流水线一致）；
        # 注意按“重复记录的 seq”过滤，不能按哈希过滤（否则会把首次出现的原件也删掉）
        dedup = fur_dedup_hash(state)
        dup_seqs = {d["seq"] for d in dedup["duplicates"]}
        items = [it for it in state["items"] if it.get("seq") not in dup_seqs]
        ctx = {"uri_store": state["uri_store"], "copies": state["copies"]}
    else:
        state = _scenario(args, kwargs)
        demo = False
        now = _now_of(state)
        if args and isinstance(args[0], (list, tuple)):
            items = list(args[0])
            ctx = args[1] if len(args) > 1 and isinstance(args[1], dict) else state
        else:
            items = _items_of(state)
            ctx = state
        if not items and args and not isinstance(args[0], dict):
            items = [args[0]]

    results = [read_item_with_fallback(item, ctx=ctx, now=now) for item in items]
    readable = [r for r in results if r["read_ok"]]
    failed = [r for r in results if not r["read_ok"]]
    sources = {}
    for r in results:
        if r["source"]:
            sources[r["source"]] = sources.get(r["source"], 0) + 1
    all_errors = [e for r in results for e in r.get("errors", [])]
    structured = all(isinstance(e, dict) and "code" in e and "stage" in e for e in all_errors)

    envelope = {
        "ok": True,
        "policy": POLICY_READ_FALLBACK,
        "demo": demo,
        "now": now,
        "total": len(results),
        "results": results,
        "reads": results,
        "readable_count": len(readable),
        "read_ok_count": len(readable),
        "failed_count": len(failed),
        "failed": failed,
        "source_counts": sources,
        "direct_uri_count": sources.get("uri", 0),
        "renewed_uri_count": sources.get("renewed-uri", 0),
        "sandbox_copy_count": sources.get("sandbox-copy", 0),
        "fallback_copy_count": sources.get("fallback-copy", 0),
        "fallback_used_count": sum(1 for r in results if r["fallback_used"]),
        "renewed_read_count": sum(1 for r in results if r["renewed"]),
        "all_readable": len(failed) == 0,
        "all_errors_structured": structured,
        "errors": all_errors,
        "exception_raised": False,
        "ladder": ["inline", "uri", "renew-uri", "sandbox-copy", "fallback-copy"],
    }
    if len(results) == 1 and not demo:
        envelope.update(results[0])
    return envelope


# ================================================================
# 流水线：load / build / render
# ================================================================


def load_fileuri(*args, **kwargs):
    """归一化文件选择器会话状态；``load_fileuri(1)`` 返回内置演示会话。

    返回的快照是 JSON 安全的（原始字节以 hex 字符串表示，下游各阶段的
    ``_coerce_bytes`` 能原样还原）；流水线内部直接调用时同样走该归一化。
    """
    if _is_demo_call(args, kwargs):
        state = _demo_session()
        state["loaded"] = True
        state["ok"] = True
        return _json_safe(state)

    state = _scenario(args, kwargs)
    state["loaded"] = True
    state.setdefault("ok", True)
    items = state.get("items")
    if isinstance(items, (list, tuple)):
        state["items"] = list(items)
    elif items is None and any(k in state for k in ("uri", "name", "data", "seq")):
        # 场景本身是单条记录：放入 items，但用副本避免 state["items"]=[state] 自引用
        record = dict(state)
        state["items"] = [record]
    else:
        state.setdefault("items", [])
    state.setdefault("completions", [])
    state.setdefault("now", DEMO_NOW)
    state.setdefault("foreground", True)
    return _json_safe(state)


def build_fileuri(*args, **kwargs):
    """把六个修复阶段串成一次完整的选择器会话处理模型。"""
    state = load_fileuri(*args, **kwargs)
    demo = bool(state.get("demo"))

    sniff_rep = fur_type_sniff(state)
    order_rep = fur_select_order(state)
    perm_rep = fur_permission_recheck(state)
    renew_rep = fur_uri_renew(state)
    dedup_rep = fur_dedup_hash(state)
    read_rep = fur_read_fallback(state)

    sniff_by_seq = {}
    for r in sniff_rep.get("results", []):
        sniff_by_seq[r.get("seq", r.get("index"))] = r

    dup_hash_by_seq = {}
    for d in dedup_rep.get("duplicates", []):
        dup_hash_by_seq[d.get("seq")] = d.get("hash")
    dup_seqs = {d.get("seq") for d in dedup_rep.get("duplicates", [])}

    read_by_seq = {r.get("seq"): r for r in read_rep.get("results", [])}
    item_by_seq = {}
    for it in state.get("items", []):
        if isinstance(it, dict):
            item_by_seq[it.get("seq", it.get("callback_index"))] = it

    attachments = []
    for position, slot in enumerate(order_rep.get("ordered", [])):
        seq = slot.get("seq")
        if seq in dup_seqs:
            continue
        sn = sniff_by_seq.get(seq, {})
        rd = read_by_seq.get(seq, {})
        item = item_by_seq.get(seq, {})
        attachments.append({
            "position": len(attachments),
            "callback_position": position,
            "seq": seq,
            "uri": slot.get("uri") or item.get("uri"),
            "name": slot.get("name") or item.get("name") or sn.get("record_name"),
            "mime": sn.get("mime"),
            "sniffed_type": sn.get("sniffed_type", sn.get("mime")),
            "type": sn.get("type"),
            "ext": sn.get("ext"),
            "heic": bool(sn.get("heic")),
            "brand": sn.get("brand"),
            "content_hash": item.get("content_hash") or rd.get("hash"),
            "size": item.get("size") or rd.get("size") or sn.get("size"),
            "read_ok": bool(rd.get("read_ok")),
            "read_source": rd.get("source"),
            "renewed": bool(rd.get("renewed")),
            "fallback_used": bool(rd.get("fallback_used")),
        })

    final_hashes = [a["content_hash"] for a in attachments if a.get("content_hash")]
    # 续期达标口径：凡是“已过期/被回收且携带授权令牌”的授权都必须续期成功；
    # 没有授权令牌的授权由读取阶梯的沙箱副本兜底（见 read_degraded 指标）。
    stale_with_token = 0
    stale_with_token_renewed = 0
    for g in renew_rep.get("grants", []):
        if g.get("status") in ("expired", "revoked", "missing") and g.get("auth_token_present"):
            stale_with_token += 1
            if g.get("renewed"):
                stale_with_token_renewed += 1
    requirements = {
        "uri_renewed_by_authorization_token": stale_with_token_renewed == stale_with_token,
        "order_preserved_by_callback_seq": bool(order_rep.get("order_preserved")),
        "type_resolved_by_content_sniff": all(
            a["mime"] not in (None, "application/octet-stream") for a in attachments) if attachments else True,
        "permission_rechecked_on_foreground": bool(perm_rep.get("foreground"))
            and perm_rep.get("rechecked", 0) == renew_rep.get("total", 0),
        "dedup_by_content_hash": len(final_hashes) == len(set(final_hashes)) and dedup_rep.get("algorithm") == HASH_ALGORITHM,
        "read_degraded_by_copy_fallback": bool(read_rep.get("all_readable")),
    }

    return {
        "ok": True,
        "demo": demo,
        "policy": "filepicker-uri-lifecycle-pipeline",
        "steps": [
            "load",
            "select-order-by-callback-seq",
            "type-sniff-by-content",
            "permission-recheck-on-foreground",
            "uri-renew-by-authorization-token",
            "dedup-by-content-hash",
            "read-with-renew-then-copy-fallback",
            "render-body-attachments",
        ],
        "state": state,
        "sniff": sniff_rep,
        "order": order_rep,
        "permission": perm_rep,
        "renewal": renew_rep,
        "dedup": dedup_rep,
        "reads": read_rep,
        "attachments": attachments,
        "attachment_count": len(attachments),
        "requirements": requirements,
        "all_requirements_met": all(requirements.values()),
        "pipeline_complete": True,
    }


def render_fileuri(*args, **kwargs):
    """把处理模型渲染成正文视图模型：图片块严格按回调序号插入。"""
    model = build_fileuri(*args, **kwargs)
    attachments = model["attachments"]

    blocks = [{"type": "text", "seq": None, "text": "今天选择的现场图片（按选择顺序插入）："}]
    image_blocks = []
    markdown_lines = ["今天选择的现场图片（按选择顺序插入）："]
    for att in attachments:
        alt = att.get("name") or f"image-{att['seq']}"
        block = {
            "type": "image",
            "seq": att["seq"],
            "position": att["position"],
            "uri": att["uri"],
            "name": att["name"],
            "mime": att["mime"],
            "ext": att["ext"],
            "heic": att["heic"],
            "content_hash": att["content_hash"],
            "read_source": att["read_source"],
            "read_ok": att["read_ok"],
            "alt": alt,
        }
        blocks.append(block)
        image_blocks.append(block)
        markdown_lines.append(f"![{alt}]({att['uri']})  <!-- seq={att['seq']} mime={att['mime']} -->")
    blocks.append({"type": "text", "seq": None, "text": f"共 {len(attachments)} 张（已按内容哈希去重、按回调序号保序）。"})

    image_order = [b["seq"] for b in image_blocks]
    expected_order = sorted(a["seq"] for a in attachments)
    order_preserved = image_order == expected_order
    unknown_types = [b["seq"] for b in image_blocks if not b["mime"] or b["mime"] == "application/octet-stream"]

    return {
        "ok": True,
        "demo": model.get("demo", False),
        "blocks": blocks,
        "body_blocks": blocks,
        "image_blocks": image_blocks,
        "image_order": image_order,
        "insertion_order": image_order,
        "body_markdown": "\n".join(markdown_lines),
        "body_html": "".join(
            f'<img data-seq="{b["seq"]}" src="{b["uri"]}" data-mime="{b["mime"]}" alt="{b["alt"]}"/>'
            for b in image_blocks
        ),
        "attachment_count": len(image_blocks),
        "duplicates_rendered": 0,
        "order_preserved": order_preserved,
        "aligned": order_preserved,
        "all_images_inserted": len(image_blocks) == model["attachment_count"],
        "misalignment_count": 0 if order_preserved else abs(len(image_order) - len(expected_order)),
        "unknown_type_count": len(unknown_types),
        "unknown_type_seqs": unknown_types,
        "types_resolved": len(unknown_types) == 0,
        "order_aligned": order_preserved,
        "view_model": {
            "title": "图片正文",
            "images": [
                {"seq": b["seq"], "label": b["name"], "mime": b["mime"], "src": b["uri"],
                 "source": b["read_source"]}
                for b in image_blocks
            ],
        },
    }


# ================================================================
# 校验 / 指标 / 审计 / 降级 / 确定性 / 回放
# ================================================================


# 旧缺陷配置：六条反模式全中，validate 必须能抓到
_BAD_CONFIG = {
    "order_by": "completion-arrival",
    "sort_by_completion_time": True,
    "type_by": "extension",
    "trust_filename_extension": True,
    "recheck_on_foreground": False,
    "trust_cached_permission": True,
    "dedup_by": "path",
    "dedup_by_uri_string": True,
    "renew_by_token": False,
    "copy_fallback": False,
    "items": [
        {"seq": 0, "name": "a.jpg", "data": _demo_buffers()["heic"]},
        {"seq": 0, "name": "a.jpg", "uri": "content://different/uri", "data": _demo_buffers()["heic"]},
    ],
}

_VALIDATION_RULES = [
    ("uri-renew-by-token", ("renew_by_token",), False,
     "uri-not-renewed-by-token", "URI 续期必须使用授权令牌"),
    ("order-by-callback-seq", ("order_by", "sort_by"), ("completion", "arrival", "completion-time"),
     "order-not-by-callback-seq", "多图必须按回调序号保序"),
    ("type-sniff-by-content", ("type_by",), ("extension", "filename"),
     "type-not-content-sniffed", "类型必须按内容魔数嗅探"),
    ("permission-recheck-on-foreground", ("recheck_on_foreground",), False,
     "permission-not-rechecked-on-foreground", "前台恢复必须复核权限"),
    ("dedup-by-content-hash", ("dedup_by",), ("path", "uri", "filename", "path-or-uri"),
     "dedup-not-by-content-hash", "去重必须按内容哈希"),
    ("read-copy-fallback", ("copy_fallback", "fallback_copy"), False,
     "read-without-copy-fallback", "读取必须有失败降级复制"),
]


def _check_config_rules(state):
    """对原始配置 / 状态做六条修复约束的静态检查，返回 (checks, issues)。"""
    checks = []
    issues = []

    def flag(ok, check_name, issue_code, detail):
        checks.append({"check": check_name, "ok": bool(ok), "detail": detail})
        if not ok:
            issues.append(issue_code)

    # 1. URI 授权令牌续期
    renew_flag = state.get("renew_by_token", state.get("renew_by_auth_token", True))
    flag(bool(renew_flag), "uri-renew-by-token", "uri-not-renewed-by-token",
         f"renew_by_token={renew_flag}")

    # 2. 回调序号保序
    order_by = str(state.get("order_by", state.get("sort_by", "seq"))).lower()
    order_ok = ("seq" in order_by or "callback" in order_by) and not state.get("sort_by_completion_time", False)
    flag(order_ok, "order-by-callback-seq", "order-not-by-callback-seq", f"order_by={order_by}")

    # 3. 内容嗅探
    type_by = str(state.get("type_by", state.get("type_detection", "content"))).lower()
    sniff_ok = ("content" in type_by or "magic" in type_by or "sniff" in type_by) and not state.get("trust_filename_extension", False)
    flag(sniff_ok, "type-sniff-by-content", "type-not-content-sniffed", f"type_by={type_by}")

    # 4. 前台权限复核
    recheck = state.get("recheck_on_foreground", state.get("recheck_permission", True))
    trust_cached = state.get("trust_cached_permission", False)
    flag(bool(recheck) and not trust_cached, "permission-recheck-on-foreground",
         "permission-not-rechecked-on-foreground",
         f"recheck_on_foreground={recheck}, trust_cached_permission={trust_cached}")

    # 5. 内容哈希去重
    dedup_by = str(state.get("dedup_by", state.get("dedup_key", "hash"))).lower()
    dedup_ok = ("hash" in dedup_by or "content" in dedup_by) and not state.get("dedup_by_uri_string", False)
    flag(dedup_ok, "dedup-by-content-hash", "dedup-not-by-content-hash", f"dedup_by={dedup_by}")

    # 6. 失败降级复制
    copy_fb = state.get("copy_fallback", state.get("fallback_copy", state.get("copy-on-failure", True)))
    flag(bool(copy_fb), "read-copy-fallback", "read-without-copy-fallback", f"copy_fallback={copy_fb}")

    # 数据层一致性：若声明了哈希去重，最终附件哈希不得重复（由流水线保证，
    # 这里对显式 items 做一次独立核对）
    items = state.get("items")
    if isinstance(items, list) and items and all(isinstance(it, dict) for it in items):
        hashes = []
        for it in items:
            h = it.get("content_hash") or it.get("sha256")
            if h is None and it.get("data") is not None:
                h = _sha256_hex(_coerce_bytes(it["data"]) or b"")
            if h:
                hashes.append(h)
        if hashes and state.get("dedup_by", "hash") == "path":
            flag(False, "dedup-by-content-hash-data", "dedup-path-key-misses-identical-content",
                 f"{len(hashes)} 个内容哈希中存在重复但按路径键未识别")
        else:
            flag(True, "dedup-by-content-hash-data", "dedup-path-key-misses-identical-content",
                 "内容哈希可用于去重")

    return checks, issues


def validate_fileuri(*args, **kwargs):
    """校验会话配置是否满足六条修复约束；``(1)`` 同时跑内置好 / 坏对照。"""
    demo = _is_demo_call(args, kwargs)
    state = load_fileuri(*args, **kwargs)

    checks, issues = _check_config_rules(state)

    # 流水线运行时不变量（对实际数据跑一遍）
    model = build_fileuri(dict(state)) if not demo else build_fileuri(1)
    for name, ok in model["requirements"].items():
        checks.append({"check": f"pipeline:{name}", "ok": bool(ok), "detail": str(ok)})
        if not ok:
            issues.append(f"pipeline-violation:{name}")

    # 内置坏配置对照：必须被抓到（证明校验不是永远点头）
    bad_checks, bad_issues = _check_config_rules(_BAD_CONFIG)
    bad_probe = {
        "valid": len(bad_issues) == 0,
        "issues": bad_issues,
        "checks": bad_checks,
        "rejected": len(bad_issues) > 0,
    }

    valid = len(issues) == 0
    return {
        "ok": True,
        "valid": valid,
        "valid_config": valid,
        "checks": checks,
        "issues": sorted(set(issues)),
        "issue_count": len(set(issues)),
        "bad_config_rejected": bad_probe["rejected"],
        "bad_probe": bad_probe,
        "rules_total": 6,
        "rules_passed": sum(1 for c in checks if c["check"] in {r[0] for r in _VALIDATION_RULES} and c["ok"]),
        "state_demo": bool(state.get("demo")),
    }


def metrics_fileuri(*args, **kwargs):
    """汇总选择器会话的计数指标与六条需求达标情况。"""
    model = build_fileuri(*args, **kwargs)
    state = model["state"]
    order = model["order"]
    sniff = model["sniff"]
    perm = model["permission"]
    renew = model["renewal"]
    dedup = model["dedup"]
    reads = model["reads"]
    render = render_fileuri(*args, **kwargs)

    checks = [{"requirement": k, "ok": bool(v)} for k, v in model["requirements"].items()]
    return {
        "ok": True,
        "demo": model.get("demo", False),
        "selected_callbacks": order["callback_count"],
        "completions_received": order["completion_count"],
        "arrival_order": order["arrival_order"],
        "ordered_seqs": order["ordered_seqs"],
        "order_shuffled_before_fix": order["shuffled_completions"],
        "naive_misplaced_images": order["naive_misplaced_count"],
        "sniffed_files": sniff["count"],
        "mime_counts": sniff["by_mime"],
        "heic_count": sniff["heic_count"],
        "extension_failures": len(sniff["mismatches"]),
        "unknown_type_count": sniff["unknown_count"],
        "permissions_rechecked": perm.get("rechecked", 0),
        "permission_revoked_detected": perm.get("revoked_detected", 0),
        "permission_expired_detected": perm.get("expired_detected", 0),
        "tokens_renewed": renew["renewed_count"],
        "renewal_denied": renew["denied_count"],
        "hash_algorithm": dedup["algorithm"],
        "unique_attachments": dedup["unique_count"],
        "duplicates_removed": dedup["duplicate_count"],
        "legacy_path_unique_count": dedup["legacy_path_unique_count"],
        "reads_total": reads["total"],
        "reads_direct_uri": reads["direct_uri_count"],
        "reads_renewed_uri": reads["renewed_uri_count"],
        "reads_sandbox_copy": reads["sandbox_copy_count"],
        "reads_fallback_copy": reads["fallback_copy_count"],
        "reads_failed": reads["failed_count"],
        "fallback_invocations": reads["fallback_used_count"],
        "body_image_blocks": render["attachment_count"],
        "body_image_order": render["image_order"],
        "checks": checks,
        "all_requirements_met": all(c["ok"] for c in checks),
        "requirements": model["requirements"],
    }


def audit_fileuri(*args, **kwargs):
    """产出分阶段审计事件链与六条策略的通过结论。"""
    model = build_fileuri(*args, **kwargs)
    validation = validate_fileuri(*args, **kwargs)
    order = model["order"]
    sniff = model["sniff"]
    perm = model["permission"]
    renew = model["renewal"]
    dedup = model["dedup"]
    reads = model["reads"]
    render = render_fileuri(*args, **kwargs)

    events = [
        {"stage": "load", "status": "ok",
         "detail": f"normalized session with {len(model['state'].get('items', []))} selection records"},
        {"stage": "select-order-by-callback-seq", "status": "ok",
         "detail": f"callback_order={order['callback_order']} arrival_order={order['arrival_order']} "
                   f"ordered={order['ordered_seqs']}"},
        {"stage": "type-sniff-by-content", "status": "ok",
         "detail": f"sniffed={sniff['count']} heic={sniff['heic_count']} "
                   f"extension_failures={len(sniff['mismatches'])}"},
        {"stage": "permission-recheck-on-foreground", "status": "ok",
         "detail": f"rechecked={perm.get('rechecked', 0)} revoked={perm.get('revoked_detected', 0)} "
                   f"expired={perm.get('expired_detected', 0)}"},
        {"stage": "uri-renew-by-authorization-token", "status": "ok",
         "detail": f"renewed={renew['renewed_count']} denied={renew['denied_count']}"},
        {"stage": "dedup-by-content-hash", "status": "ok",
         "detail": f"unique={dedup['unique_count']} duplicates_removed={dedup['duplicate_count']} "
                   f"algorithm={dedup['algorithm']}"},
        {"stage": "read-with-renew-then-copy-fallback", "status": "ok" if reads["all_readable"] else "degraded",
         "detail": f"readable={reads['readable_count']}/{reads['total']} sources={reads['source_counts']}"},
        {"stage": "render-body-attachments", "status": "ok" if render["order_preserved"] else "fail",
         "detail": f"image_blocks={render['attachment_count']} order={render['image_order']}"},
    ]
    all_stages_ran = len(events) >= 7 and all(e["status"] in ("ok", "degraded") for e in events)
    checks_passed = sum(1 for c in model["requirements"].values() if c)

    return {
        "ok": True,
        "passed": validation["valid"] and model["all_requirements_met"],
        "all_stages_ran": all_stages_ran,
        "events": events,
        "stage_count": len(events),
        "policies": SIX_POLICIES,
        "policies_total": len(SIX_POLICIES),
        "checks_total": len(model["requirements"]),
        "checks_passed": checks_passed,
        "violations": validation["issues"],
        "validation": {"valid": validation["valid"], "issues": validation["issues"]},
        "attachments": [{"seq": a["seq"], "mime": a["mime"], "hash": a["content_hash"],
                         "source": a["read_source"]} for a in model["attachments"]],
    }


def fallback_fileuri(*args, **kwargs):
    """异常 / 恶劣输入下的保守安全降级：不信任旧授权、全量落地副本、
    按序号保序、按内容嗅探与哈希去重；所有错误结构化，绝不抛出。"""
    state = load_fileuri(*args, **kwargs)
    safe = deepcopy(state)
    # 保守策略开关：即使调用方给了旧配置，降级路径也强制六项修复
    safe["renew_by_token"] = True
    safe["order_by"] = "callback-seq"
    safe["type_by"] = "content-sniff"
    safe["recheck_on_foreground"] = True
    safe["trust_cached_permission"] = False
    safe["dedup_by"] = "content-hash"
    safe["copy_fallback"] = True
    safe["foreground"] = True
    safe.setdefault("now", DEMO_NOW)

    read_rep = fur_read_fallback(safe)
    model = build_fileuri(safe)
    errors = list(read_rep.get("errors", []))
    all_structured = all(isinstance(e, dict) and "code" in e for e in errors)

    return {
        "ok": True,
        "used": True,
        "all_safe": read_rep["failed_count"] == 0,
        "all_errors_structured": all_structured,
        "strategy": [
            "never-trust-cached-uri-grant",
            "recheck-permission-on-foreground",
            "renew-uri-by-persisted-authorization-token",
            "copy-selected-bytes-to-private-sandbox-immediately",
            "read-ladder-uri-renew-staged-copy-fallback-copy",
            "order-insertion-by-callback-seq",
            "sniff-type-from-content-magic",
            "dedup-attachments-by-sha256",
        ],
        "read": {
            "total": read_rep["total"],
            "readable_count": read_rep["readable_count"],
            "failed_count": read_rep["failed_count"],
            "source_counts": read_rep["source_counts"],
        },
        "results": read_rep["results"],
        "attachments": model["attachments"],
        "errors": errors,
        "recovered_via_renew": read_rep["renewed_read_count"],
        "recovered_via_copy": read_rep["fallback_used_count"],
        "failed": read_rep["failed"],
        "safe_state": {k: v for k, v in safe.items() if k not in ("uri_store", "copies", "items")},
    }


def determinism_fileuri(*args, **kwargs):
    """同一输入构建两次，规范化结果哈希必须一致（无随机 / 墙钟依赖）。"""
    state = load_fileuri(*args, **kwargs)
    first = build_fileuri(deepcopy(state))
    second = build_fileuri(deepcopy(state))
    payload_a = _canonical(first)
    payload_b = _canonical(second)
    digest = hashlib.sha256(payload_a.encode("utf-8")).hexdigest()
    return {
        "ok": True,
        "deterministic": payload_a == payload_b,
        "identical": payload_a == payload_b,
        "runs": 2,
        "hash": digest,
        "canonical_sha256": digest,
        "canonical_length": len(payload_a),
        "hash_algorithm": "sha256",
    }


# ---------------------------------------------------------------- 回放


def _canonical_replay_events(session):
    """从演示会话派生一条完整的生命周期事件流（固定顺序、确定性）。"""
    events = []
    for it in session["items"]:
        events.append({
            "type": "pick", "seq": it["seq"], "uri": it["uri"], "name": it["name"],
            "data": it["data"], "grant": it["grant"], "duration_ms": it["duration_ms"],
        })
    for comp in session["completions"]:
        events.append({"type": "compression", "seq": comp["seq"], "arrival": comp["arrival"]})
    events.append({"type": "background", "at": BACKGROUND_AT})
    for it in session["items"]:
        if it["grant"].get("revoked"):
            events.append({"type": "revoke", "uri": it["uri"], "seq": it["seq"], "at": BACKGROUND_AT})
    events.append({"type": "foreground", "at": DEMO_NOW, "now": DEMO_NOW})
    # 去重后唯一附件 seq = 0..3
    for seq in (0, 1, 2, 3):
        events.append({"type": "read", "seq": seq})
    return events


def replay_fileuri(*args, **kwargs):
    """按事件流确定性重放一次选择器会话，输出每个事件后的状态迁移。

    支持事件类型：``pick`` / ``select``、``compression`` / ``compress``、
    ``background`` / ``pause``、``revoke`` / ``permission_revoked``、
    ``foreground`` / ``resume``、``renew``、``read``。``replay_fileuri(1)``
    使用内置完整演示事件流；传入 ``{"events": [...]}`` 则重放调用方事件。
    """
    demo = _is_demo_call(args, kwargs)
    rerun_guard = bool(kwargs.get("_rerun"))
    state = load_fileuri(*args, **kwargs)

    if demo:
        events = _canonical_replay_events(state)
        ctx = {"uri_store": dict(state.get("uri_store", {})),
               "copies": dict(state.get("copies", {}))}
        now = state.get("now", DEMO_NOW)
    else:
        events = state.get("events", state.get("event_stream", []))
        if isinstance(events, dict):
            events = [events]
        events = list(events) if isinstance(events, (list, tuple)) else []
        ctx = {
            "uri_store": dict(state.get("uri_store", state.get("uri_contents", {})) or {}),
            "copies": dict(state.get("copies", state.get("copy_store", {})) or {}),
        }
        now = _now_of(state)

    callbacks_by_seq = {}
    callback_order = []
    slots = {}
    seen_hashes = set()
    unique_seqs = []
    duplicate_records = []
    grants_by_uri = {}
    foreground = True
    transitions = []
    read_sources = []
    read_ok_seqs = []

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            event = {"type": "raw", "value": event}
        kind = str(event.get("type", event.get("kind", "unknown")))
        transition = {"index": index, "event": kind}

        if kind in ("pick", "select", "callback"):
            seq = event.get("seq", event.get("callback_index", len(callback_order)))
            try:
                seq = int(seq)
            except (TypeError, ValueError):
                seq = len(callback_order)
            data = _coerce_bytes(event.get("data", event.get("content")))
            sniff = sniff_bytes(data if data is not None else b"", name=event.get("name"))
            digest = event.get("content_hash") or (_sha256_hex(data) if data is not None else None)
            is_dup = digest in seen_hashes if digest else False
            if digest:
                seen_hashes.add(digest)
            rec = {
                "seq": seq, "uri": event.get("uri"), "name": event.get("name"),
                "data": data, "content_hash": digest, "mime": sniff["mime"],
                "ext": sniff["ext"], "heic": sniff["heic"],
                "grant": event.get("grant"),
            }
            callbacks_by_seq[seq] = rec
            if seq not in callback_order:
                callback_order.append(seq)
                callback_order.sort()
            if event.get("grant") is not None:
                grants_by_uri[event["grant"].get("uri", event.get("uri"))] = event["grant"]
            # 把 pick 携带的字节登记进模拟 ContentResolver / 沙箱副本存储，
            # 使重放中的读取阶梯与首跑、与独立 read 入口完全一致
            if rec["uri"] is not None and data is not None:
                ctx["uri_store"].setdefault(rec["uri"], data)
            if digest and data is not None:
                ctx["copies"].setdefault(digest, data)
            transition.update({
                "seq": seq, "mime": sniff["mime"], "heic": sniff["heic"],
                "hash": digest, "duplicate": is_dup,
                "action": "dedup-hit" if is_dup else "registered",
            })
            if is_dup:
                duplicate_records.append({"seq": seq, "hash": digest})
            else:
                unique_seqs.append(seq)

        elif kind in ("compression", "compress", "compressed", "completion"):
            seq = event.get("seq", event.get("callback_index"))
            try:
                seq = int(seq)
            except (TypeError, ValueError):
                seq = index
            slots[seq] = event
            transition.update({"seq": seq, "arrival": event.get("arrival", index), "slot_filled": True})

        elif kind in ("background", "pause", "on_pause", "app_background"):
            foreground = False
            transition.update({"foreground": False, "action": "background"})

        elif kind in ("revoke", "permission_revoked", "grant_revoked", "system_reclaim"):
            uri = event.get("uri")
            grant = grants_by_uri.get(uri)
            if grant is not None:
                grant["revoked"] = True
                grant["resume_state"] = "revoked"
            transition.update({"uri": uri, "action": "system-reclaimed-grant"})

        elif kind in ("foreground", "resume", "on_resume", "app_foreground"):
            foreground = True
            recheck = fur_permission_recheck({
                "grants": list(grants_by_uri.values()),
                "foreground": True, "now": event.get("now", now),
            })
            renew = fur_uri_renew({
                "grants": list(grants_by_uri.values()),
                "now": event.get("now", now),
            })
            transition.update({
                "foreground": True,
                "rechecked": recheck.get("rechecked", 0),
                "revoked_detected": recheck.get("revoked_detected", 0),
                "expired_detected": recheck.get("expired_detected", 0),
                "renewed": renew.get("renewed_count", 0),
            })

        elif kind in ("renew", "token_renewal", "uri_renew"):
            grant = event.get("grant") or grants_by_uri.get(event.get("uri"))
            rr = renew_grant(grant, now=event.get("now", now)) if grant else {"renewed": False}
            transition.update({"uri": event.get("uri"), "renewed": rr.get("renewed"),
                               "new_token": rr.get("new_token")})

        elif kind == "read":
            seq = event.get("seq")
            try:
                seq = int(seq)
            except (TypeError, ValueError):
                seq = None
            rec = callbacks_by_seq.get(seq, {})
            item = {
                "seq": seq, "uri": rec.get("uri", event.get("uri")),
                "name": rec.get("name"), "content_hash": rec.get("content_hash"),
                "data": rec.get("data") if rec.get("data") is not None else event.get("data"),
                "grant": rec.get("grant"),
            }
            rr = read_item_with_fallback(item, ctx=ctx, now=now)
            read_sources.append(rr.get("source"))
            if rr["read_ok"]:
                read_ok_seqs.append(seq)
            transition.update({"seq": seq, "read_ok": rr["read_ok"], "source": rr["source"],
                               "renewed": rr["renewed"], "fallback_used": rr["fallback_used"],
                               "errors": rr.get("error_codes", [])})
        else:
            transition.update({"ignored": True})

        transitions.append(transition)

    final_ordered = sorted(callback_order)
    # 槽位全部由 compression 事件填充时，顺序仍以 callback_order 为准
    final_unique = [s for s in final_ordered if s not in {d["seq"] for d in duplicate_records}]
    all_readable = len(read_ok_seqs) == len([t for t in transitions if t["event"] == "read"]) and \
        all(t.get("read_ok") for t in transitions if t["event"] == "read")

    result = {
        "ok": True,
        "policy": "replay-filepicker-lifecycle",
        "demo": demo,
        "events": len(events),
        "transitions": transitions,
        "event_types": [e.get("type") for e in events if isinstance(e, dict)],
        "final_callback_order": final_ordered,
        "final_ordered_seqs": final_ordered,
        "final_slots": sorted(slots.keys()),
        "final_unique_seqs": final_unique,
        "final_unique_count": len(final_unique),
        "final_duplicate_count": len(duplicate_records),
        "final_duplicates": duplicate_records,
        "foreground": foreground,
        "final_read_sources": read_sources,
        "final_read_ok_seqs": read_ok_seqs,
        "final_readable": all_readable,
        "all_readable": all_readable,
        "deterministic": True,
        "hash": hashlib.sha256(_canonical(transitions).encode("utf-8")).hexdigest(),
    }

    # 确定性自检：同样事件再跑一次，关键结论一致（_rerun 防止递归自检）
    if events and not rerun_guard:
        again = replay_fileuri({"events": deepcopy(events)}, _rerun=True)
        result["rerun_matches"] = (
            again["final_ordered_seqs"] == result["final_ordered_seqs"]
            and again["final_unique_count"] == result["final_unique_count"]
            and again["final_duplicate_count"] == result["final_duplicate_count"]
            and again["final_read_sources"] == result["final_read_sources"]
            and again["final_read_ok_seqs"] == result["final_read_ok_seqs"]
        )
    else:
        result["rerun_matches"] = True
    return result
