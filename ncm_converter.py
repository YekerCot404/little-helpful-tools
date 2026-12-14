#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NCM 批量转换工具
将网易云音乐 .ncm 文件解密还原为原始 FLAC / MP3（可选：通过 ffmpeg 把 FLAC 转码为 MP3）。

用途说明：
  .ncm 是网易云音乐的加密封装格式，内部音频通常是 FLAC 或 MP3。
  本工具按公开算法把音频还原出来，适合转换到自己的播放器使用。
  请仅转换您自己有权使用的音乐文件。

基本用法：
  python ncm_converter.py <文件或文件夹> [<文件或文件夹> ...] [选项]

  文件夹会被递归查找，转换其中的所有 .ncm 文件。
  双击「批量转换NCM.bat」或直接双击本脚本（无参数）会弹出文件夹选择窗口。

选项：
  --out 目录        所有输出文件保存到指定目录（默认：与每个 .ncm 同目录）
  --format 类型      original=还原原始格式（默认）；mp3=把 FLAC 等转码为 MP3（需要 ffmpeg）
  --bitrate 数值     MP3 转码码率，默认 320
  --no-tag          不写入歌曲名/歌手/专辑/封面信息（默认写入，需要 mutagen，缺失时自动跳过）
  --cover           额外把封面图片单独保存为 .jpg/.png 文件
  --force           覆盖已存在的输出文件（默认跳过已存在的）
  --no-recursive    不递归子文件夹
"""

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad as _aes_unpad
    HAVE_AES = True
except ImportError:
    HAVE_AES = False

try:
    import mutagen  # noqa: F401
    HAVE_MUTAGEN = True
except ImportError:
    HAVE_MUTAGEN = False

# ---------------------------------------------------------------------------
# NCM 格式常量（与公开实现一致）
# ---------------------------------------------------------------------------
MAGIC_NEW = b"CTENFDAM"          # 新版文件头（8 字节）
MAGIC_OLD = b"CUES"              # 老版本文件头（4 字节）
CORE_KEY = bytes.fromhex("687A4852416D736F356B496E62617857")   # 加密 RC4 密钥用的 AES 密钥
META_KEY = bytes.fromhex("2331346C6A6B5F215C5D2630553C2728")   # 加密歌曲信息用的 AES 密钥
KEY_XOR = 0x64                   # 密钥区逐字节异或值
META_XOR = 0x63                  # 信息区逐字节异或值
KEY_PREFIX = b"neteasecloudmusic"            # 密钥明文前缀（17 字节）
META_PREFIX = b"163 key(Don't modify):"    # 信息区前缀

EXT_MAP = {"flac": ".flac", "mp3": ".mp3", "m4a": ".m4a", "aac": ".m4a",
           "ogg": ".ogg", "wav": ".wav", "bin": ".bin"}

ILLEGAL_RE = re.compile(r'[\\/:*?"<>|\x00-\x1f]')


# ---------------------------------------------------------------------------
# 加解密
# ---------------------------------------------------------------------------
def _aes_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).decrypt(data)


def _aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    # 仅用于自建测试样本
    return AES.new(key, AES.MODE_ECB).encrypt(data)


def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def _pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    if not data:
        raise ValueError("数据为空，无法去填充")
    n = data[-1]
    if n < 1 or n > block:
        raise ValueError("PKCS7 填充无效")
    return data[:-n]


def _build_keybox(rc4_key: bytes) -> bytes:
    """按 ncm 自定义的 RC4 变体生成 256 字节密钥盒。"""
    s = bytearray(range(256))
    j = 0
    kl = len(rc4_key)
    for i in range(256):
        j = (j + s[i] + rc4_key[i % kl]) & 0xFF
        s[i], s[j] = s[j], s[i]
    keybox = bytearray(256)
    for i in range(256):
        j = (i + 1) & 0xFF
        sj = s[j]
        sjj = s[(sj + j) & 0xFF]
        keybox[i] = s[(sjj + sj) & 0xFF]
    return bytes(keybox)


def _xor_keybox(data: bytes, keybox: bytes) -> bytes:
    """每个字节与 keybox[位置 % 256] 异或（加密/解密同函数）。

    实现：按位置对 256 取余分 256 组，每组用查表法（bytes.translate）
    整体异或，再写回对应余数位置 —— 全部走 C 级操作，速度远快于逐字节循环。
    """
    n = len(data)
    if n == 0:
        return b""
    tables = [bytes(b ^ keybox[r] for b in range(256)) for r in range(256)]
    out = bytearray(n)
    for r in range(256):
        seg = data[r::256]
        if seg:
            out[r::256] = seg.translate(tables[r])
    return bytes(out)


# ---------------------------------------------------------------------------
# NCM 文件解析
# ---------------------------------------------------------------------------
class NCMFile:
    """解析并解密一个 .ncm 文件。"""

    def __init__(self, path):
        self.path = Path(path)
        self.variant = ""
        self.meta = {"title": "", "artist": "", "album": "", "format": ""}
        self.cover = b""
        self.audio = b""
        self._parse_and_decrypt()

    def _parse_and_decrypt(self):
        data = self.path.read_bytes()
        if len(data) < 20:
            raise ValueError("文件太小，不是有效的 NCM 文件")

        hdr = data[:8]
        if hdr == MAGIC_NEW:
            self.variant = "新版"
            pos = 10                      # 8 字节文件头 + 2 字节未知
        elif hdr[:4] == MAGIC_OLD:
            self.variant = "旧版"
            pos = 8                       # 4 字节文件头 + 4 字节版本/未知
        else:
            raise ValueError("文件头不匹配，不是有效的 NCM 文件")

        # --- 密钥区 ---
        key_len = int.from_bytes(data[pos:pos + 4], "little")
        pos += 4
        if key_len <= 0 or key_len > len(data) - pos:
            raise ValueError("密钥区长度异常")
        enc_key = data[pos:pos + key_len]
        pos += key_len

        # --- 歌曲信息区 ---
        meta_len = int.from_bytes(data[pos:pos + 4], "little")
        pos += 4
        if meta_len < 0 or meta_len > len(data) - pos:
            raise ValueError("信息区长度异常")
        enc_meta = data[pos:pos + meta_len]
        pos += meta_len

        # --- 跳过 CRC(4) + 未知(5)，读取封面 ---
        pos += 9
        cover_len = int.from_bytes(data[pos:pos + 4], "little")
        pos += 4
        if cover_len < 0 or cover_len > len(data) - pos:
            raise ValueError("封面区长度异常")
        self.cover = data[pos:pos + cover_len]
        pos += cover_len

        enc_audio = data[pos:]
        if not enc_audio:
            raise ValueError("没有音频数据")

        # --- 解密 RC4 密钥 ---
        if not HAVE_AES:
            raise RuntimeError("缺少 pycryptodome 库，请先运行：py -3 -m pip install pycryptodome")
        xor_key = bytes(b ^ KEY_XOR for b in enc_key)
        plain_key = _pkcs7_unpad(_aes_ecb_decrypt(xor_key, CORE_KEY))
        if not plain_key.startswith(KEY_PREFIX) or len(plain_key) <= len(KEY_PREFIX):
            raise ValueError("密钥解密失败（文件可能已损坏）")
        rc4_key = plain_key[len(KEY_PREFIX):]

        # --- 解密歌曲信息（可选） ---
        if meta_len > 0:
            self._decrypt_metadata(enc_meta)

        # --- 解密音频 ---
        keybox = _build_keybox(rc4_key)
        self.audio = _xor_keybox(enc_audio, keybox)

    def _decrypt_metadata(self, enc_meta: bytes) -> None:
        try:
            xor_meta = bytes(b ^ META_XOR for b in enc_meta)
            b64data = xor_meta[len(META_PREFIX):]
            decoded = base64.b64decode(b64data)
            plain = _pkcs7_unpad(_aes_ecb_decrypt(decoded, META_KEY))
            text = plain.decode("utf-8", "replace")
            idx = text.find(":")
            if idx <= 0:
                return
            obj = json.loads(text[idx + 1:])
            if not isinstance(obj, dict):
                return
            if text[:idx] == "dj":
                obj = obj.get("mainMusic") or {}
            if not isinstance(obj, dict):
                return
            self.meta = {
                "title": str(obj.get("musicName") or "").strip(),
                "artist": self._artists(obj.get("artist")),
                "album": str(obj.get("album") or "").strip(),
                "format": str(obj.get("format") or "").strip().lower(),
            }
        except Exception:
            # 信息解密失败不影响音频还原
            self.meta = {"title": "", "artist": "", "album": "", "format": ""}

    @staticmethod
    def _artists(raw) -> str:
        names = []
        if isinstance(raw, list):
            for a in raw:
                if isinstance(a, (list, tuple)) and a and a[0]:
                    names.append(str(a[0]))
        return " / ".join(dict.fromkeys(names))


def detect_format(audio: bytes, meta_format: str) -> str:
    """根据实际字节识别音频格式，识别不了再用信息区记录的格式。"""
    if audio[:4] == b"fLaC":
        return "flac"
    if audio[:3] == b"ID3":
        return "mp3"
    if len(audio) >= 2 and audio[0] == 0xFF and (audio[1] & 0xE0) == 0xE0:
        return "mp3"
    if len(audio) >= 12 and audio[4:8] == b"ftyp":
        return "m4a"
    if audio[:4] == b"RIFF" and audio[8:12] == b"WAVE":
        return "wav"
    if meta_format in EXT_MAP:
        return meta_format
    return "bin"


def safe_name(text: str, fallback: str) -> str:
    text = ILLEGAL_RE.sub(" ", text or "")
    text = re.sub(r"\s+", " ", text).strip().strip(".")
    if not text:
        return fallback
    return text[:150]


def cover_suffix(cover: bytes) -> str:
    if cover[:3] == b"\xFF\xD8\xFF":
        return ".jpg"
    if cover[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png"
    return ".img"


def cover_mime(cover: bytes) -> str:
    return {"jpg": "image/jpeg", "png": "image/png"}.get(cover_suffix(cover).lstrip("."), "application/octet-stream")


# ---------------------------------------------------------------------------
# 标签写入（需要 mutagen）
# ---------------------------------------------------------------------------
def write_tags(path: Path, fmt: str, meta: dict, cover: bytes) -> bool:
    if not HAVE_MUTAGEN:
        return False
    title, artist, album = meta["title"], meta["artist"], meta["album"]
    try:
        if fmt == "mp3":
            from mutagen.id3 import APIC, TALB, TIT2, TPE1
            from mutagen.mp3 import MP3
            audio = MP3(str(path))
            if audio.tags is None:
                audio.add_tags()
            if title:
                audio["TIT2"] = TIT2(encoding=3, text=[title])
            if album:
                audio["TALB"] = TALB(encoding=3, text=[album])
            if artist:
                audio["TPE1"] = TPE1(encoding=3, text=[artist])
                audio["TPE2"] = TPE1(encoding=3, text=[artist])
            if cover:
                audio["APIC"] = APIC(encoding=3, mime=cover_mime(cover), type=3, desc="Cover", data=cover)
            audio.save()
            return True
        if fmt == "flac":
            from mutagen.flac import FLAC, Picture
            audio = FLAC(str(path))
            if title:
                audio["title"] = title
            if album:
                audio["album"] = album
            if artist:
                audio["artist"] = artist
                audio["albumartist"] = artist
            if cover:
                pic = Picture()
                pic.type = 3
                pic.mime = cover_mime(cover)
                pic.desc = "Cover"
                pic.data = cover
                audio.add_picture(pic)
            audio.save()
            return True
    except Exception:
        return False
    return False


# ---------------------------------------------------------------------------
# 转换
# ---------------------------------------------------------------------------
def find_ffmpeg():
    return shutil.which("ffmpeg")


def transcode(src_audio: bytes, inner_fmt: str, target_fmt: str, bitrate: int) -> bytes:
    """用 ffmpeg 把音频转码，返回新格式的字节。"""
    ffmpeg = find_ffmpeg()
    if not ffmpeg:
        return None
    import tempfile
    with tempfile.TemporaryDirectory(prefix="ncm_conv_") as td:
        tin = os.path.join(td, f"in.{inner_fmt}")
        tout = os.path.join(td, f"out.{target_fmt}")
        with open(tin, "wb") as f:
            f.write(src_audio)
        codec = "libmp3lame" if target_fmt == "mp3" else target_fmt
        cmd = [ffmpeg, "-y", "-loglevel", "error", "-i", tin, "-vn"]
        if target_fmt == "mp3":
            cmd += ["-codec:a", "libmp3lame", "-b:a", f"{bitrate}k"]
        else:
            cmd += ["-codec:a", codec]
        cmd += [tout]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(cmd, capture_output=True, creationflags=flags)
        if proc.returncode != 0 or not os.path.exists(tout):
            return None
        with open(tout, "rb") as f:
            return f.read()


def convert_one(src: Path, args) -> tuple:
    """转换单个文件。返回 (状态, 输出路径或 None, 附加说明)。"""
    stem = src.stem
    try:
        ncm = NCMFile(src)
        inner = detect_format(ncm.audio, ncm.meta["format"])

        # 决定最终格式
        requested = args.format
        if requested == "original":
            out_fmt = inner
        elif requested == "flac" and inner == "mp3":
            print(f"  [提示] {src.name} 内部本就是 MP3，无法无损转成 FLAC，保持 MP3 输出。")
            out_fmt = "mp3"
        elif requested != inner:
            out_fmt = requested          # 需要转码
        else:
            out_fmt = inner

        # 生成输出文件名
        title = ncm.meta["title"] or stem
        if ncm.meta["artist"]:
            base = f"{ncm.meta['artist']} - {title}"
        else:
            base = title
        base = safe_name(base, stem)
        out_name = base + EXT_MAP.get(out_fmt, ".bin")

        out_dir = Path(args.out).expanduser() if args.out else src.parent
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / out_name

        if out.exists() and not args.force:
            return ("skip", out, "输出文件已存在")

        if out_fmt == inner:
            out_bytes = ncm.audio
        else:
            out_bytes = transcode(ncm.audio, inner, out_fmt, args.bitrate)
            if out_bytes is None:
                print(f"  [提示] 未找到 ffmpeg，无法转码为 {out_fmt}，改为输出原始 {inner} 格式。")
                out_fmt = inner
                out = out.with_suffix(EXT_MAP.get(out_fmt, ".bin"))
                if out.exists() and not args.force:
                    return ("skip", out, "输出文件已存在")
                out_bytes = ncm.audio

        with open(out, "wb") as f:
            f.write(out_bytes)

        if not args.no_tag:
            wrote = write_tags(out, out_fmt, ncm.meta, ncm.cover)
            if not wrote and HAVE_MUTAGEN:
                print(f"  [提示] 写入歌曲信息失败（音频本身不受影响）。")

        if args.cover and ncm.cover:
            cover_out = out.with_suffix(cover_suffix(ncm.cover))
            with open(cover_out, "wb") as f:
                f.write(ncm.cover)

        return ("ok", out, f"{ncm.variant} · {inner} → {out_fmt}")
    except Exception as e:
        return ("fail", None, str(e))


def collect_files(paths, recursive):
    files = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            it = p.rglob("*") if recursive else p.glob("*")
            for f in it:
                if f.is_file() and f.suffix.lower() == ".ncm":
                    files.append(f)
        elif p.is_file() and p.suffix.lower() == ".ncm":
            files.append(p)
        else:
            print(f"跳过（不是文件夹或 .ncm 文件）：{p}")
    # 去重并保持顺序
    seen = set()
    result = []
    for f in files:
        key = str(f.resolve())
        if key not in seen:
            seen.add(key)
            result.append(f)
    return result


def pick_folder():
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        sel = filedialog.askdirectory(title="请选择存放 .ncm 歌曲的文件夹")
        root.destroy()
        return [Path(sel)] if sel else []
    except Exception:
        return []


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ncm_converter",
        description="批量把网易云音乐 .ncm 文件还原为 FLAC / MP3（请仅转换您自己有权使用的音乐）。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="*", help="一个或多个 .ncm 文件或文件夹")
    parser.add_argument("--out", metavar="目录", default=None, help="输出目录（默认与源文件同目录）")
    parser.add_argument("--format", choices=["original", "mp3", "flac"], default="original",
                        help="original=还原原始格式（默认）；mp3=把 FLAC 等转码为 MP3（需要 ffmpeg）")
    parser.add_argument("--bitrate", type=int, default=320, help="MP3 转码码率 kbps（默认 320）")
    parser.add_argument("--no-tag", action="store_true", help="不写入歌曲信息/封面")
    parser.add_argument("--cover", action="store_true", help="额外保存封面图片文件")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的输出文件")
    parser.add_argument("--no-recursive", action="store_true", help="不递归子文件夹")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    if not HAVE_AES:
        print("缺少 pycryptodome 库，请先执行：py -3 -m pip install pycryptodome")
        return 1

    paths = list(args.paths)
    if not paths:
        paths = pick_folder()
    if not paths:
        parser.print_help()
        return 2

    files = collect_files(paths, recursive=not args.no_recursive)
    if not files:
        print("没有找到任何 .ncm 文件。")
        return 0

    print(f"共找到 {len(files)} 个 .ncm 文件，开始转换……\n")
    ok = skip = fail = 0
    failures = []
    for src in files:
        try:
            status, out, note = convert_one(src, args)
        except Exception as e:
            status, out, note = "fail", None, str(e)
        if status == "ok":
            ok += 1
            print(f"[成功] {src.name} → {out.name}")
            if note:
                print(f"        ({note})")
        elif status == "skip":
            skip += 1
            print(f"[跳过] {src.name}：{note}（{out}）")
        else:
            fail += 1
            failures.append((src, note))
            print(f"[失败] {src.name}：{note}")

    print("\n转换完成：成功 {} 个，跳过 {} 个，失败 {} 个。".format(ok, skip, fail))
    if failures:
        for src, note in failures:
            print(f"  - {src.name}: {note}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
