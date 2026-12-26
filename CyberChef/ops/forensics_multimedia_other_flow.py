"""Forensics (9), Multimedia (27), Other (21), Flow control (10) ops + bake_recipe for CyberChef Sublime plugin."""
import base64
import binascii
import collections
import colorsys
import datetime
import hashlib
import hmac
import html
import json
import math
import os
import plistlib
import random
import re
import secrets
import shutil
import struct
import subprocess
import tempfile
import time
import uuid
import zlib

from .core import (
    REGISTRY,
    bytes_to_str,
    hex_to_bytes,
    normalize_args,
    png_decode_rgba,
    png_encode_rgba,
    png_to_data_uri,
    register,
    resolve_delim,
    to_bool as _to_bool,
    to_bytes,
    to_float as _to_float,
    to_int as _to_int,
    unescape_c,
)
from .extractors_codetidy import _HTMLTextParser, _parse_flac, _parse_wav


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------


def _bin_bytes(data):
    """Extract raw byte stream, preserving 1:1 latin-1 bytes from bytes_to_str when applicable."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    s = str(data)
    if not s:
        return b""
    if all(ord(c) <= 255 for c in s):
        return s.encode("latin-1")
    return s.encode("utf-8", "surrogateescape")


def _smart_bytes(data):
    """Extract bytes using latin-1 if binary control chars exist anywhere, else UTF-8."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    s = str(data)
    if not s:
        return b""
    if all(ord(c) <= 255 for c in s) and any(ord(c) == 0 or (0x80 <= ord(c) <= 0x9F) or (ord(c) < 32 and ord(c) not in (9, 10, 13)) for c in s):
        return s.encode("latin-1")
    return to_bytes(s)


def _clamp(v, lo=0, hi=255):
    return lo if v < lo else (hi if v > hi else v)


# ===========================================================================
# 1. FORENSICS (9 operations)
# ===========================================================================

# (offset, magic_bytes, mask_or_None, name, ext, mime, category)
_FILE_SIGNATURES = [
    # Images
    (0, b"\x89PNG\r\n\x1a\n", None, "PNG image", "png", "image/png", "Images"),
    (0, b"\xff\xd8\xff\xe0", None, "JPEG image (JFIF)", "jpg", "image/jpeg", "Images"),
    (0, b"\xff\xd8\xff\xe1", None, "JPEG image (EXIF)", "jpg", "image/jpeg", "Images"),
    (0, b"\xff\xd8\xff\xe2", None, "JPEG image (ICC)", "jpg", "image/jpeg", "Images"),
    (0, b"\xff\xd8\xff\xdb", None, "JPEG image (Raw)", "jpg", "image/jpeg", "Images"),
    (0, b"\xff\xd8\xff", None, "JPEG image", "jpg", "image/jpeg", "Images"),
    (0, b"GIF87a", None, "GIF image (87a)", "gif", "image/gif", "Images"),
    (0, b"GIF89a", None, "GIF image (89a)", "gif", "image/gif", "Images"),
    (0, b"BM", None, "BMP image", "bmp", "image/bmp", "Images"),
    (0, b"II*\x00", None, "TIFF image (Little Endian)", "tif", "image/tiff", "Images"),
    (0, b"MM\x00*", None, "TIFF image (Big Endian)", "tif", "image/tiff", "Images"),
    (0, b"\x00\x00\x01\x00", None, "Windows Icon (ICO)", "ico", "image/x-icon", "Images"),
    (0, b"\x00\x00\x02\x00", None, "Windows Cursor (CUR)", "cur", "image/x-icon", "Images"),
    (0, b"8BPS", None, "Adobe Photoshop (PSD)", "psd", "image/vnd.adobe.photoshop", "Images"),
    (0, b"\x00\x00\x00\x0cjP  \r\n\x87\n", None, "JPEG 2000", "jp2", "image/jp2", "Images"),
    (0, b"\xff\x0a", None, "JPEG XL", "jxl", "image/jxl", "Images"),
    (0, b"\x00\x00\x00\x0cJXL ", None, "JPEG XL container", "jxl", "image/jxl", "Images"),
    (0, b"P1\n", None, "Netpbm PBM (ASCII)", "pbm", "image/x-portable-bitmap", "Images"),
    (0, b"P4\n", None, "Netpbm PBM (Binary)", "pbm", "image/x-portable-bitmap", "Images"),
    (0, b"P5\n", None, "Netpbm PGM (Binary)", "pgm", "image/x-portable-graymap", "Images"),
    (0, b"P6\n", None, "Netpbm PPM (Binary)", "ppm", "image/x-portable-pixmap", "Images"),
    (0, b"icns", None, "Apple Icon Image (ICNS)", "icns", "image/icns", "Images"),
    (0, b"qoif", None, "Quite OK Image (QOI)", "qoi", "image/qoi", "Images"),
    # Video
    (0, b"\x1aE\xdf\xa3", None, "Matroska / WebM container", "mkv", "video/x-matroska", "Video"),
    (0, b"FLV\x01", None, "Flash Video (FLV)", "flv", "video/x-flv", "Video"),
    (0, b"0&\xb2u\x8ef\xcf\x11\xa6\xd9\x00\xaa\x00b\xce\x6c", None, "ASF / WMV / WMA", "asf", "video/x-ms-asf", "Video"),
    (0, b"\x00\x00\x01\xba", None, "MPEG Program Stream", "mpg", "video/mpeg", "Video"),
    (0, b"\x00\x00\x01\xb3", None, "MPEG Video Stream", "mpg", "video/mpeg", "Video"),
    (0, b"RMF\x00", None, "RealMedia", "rm", "application/vnd.rn-realmedia", "Video"),
    # Audio
    (0, b"ID3", None, "MP3 audio (ID3v2)", "mp3", "audio/mpeg", "Audio"),
    (0, b"\xff\xfb", None, "MP3 audio (MPEG-1 Layer 3)", "mp3", "audio/mpeg", "Audio"),
    (0, b"\xff\xf3", None, "MP3 audio (MPEG-2 Layer 3)", "mp3", "audio/mpeg", "Audio"),
    (0, b"\xff\xf2", None, "MP3 audio (MPEG-2.5 Layer 3)", "mp3", "audio/mpeg", "Audio"),
    (0, b"fLaC", None, "FLAC audio", "flac", "audio/flac", "Audio"),
    (0, b"OggS", None, "Ogg container (Vorbis/Opus/Theora)", "ogg", "audio/ogg", "Audio"),
    (0, b"MThd", None, "MIDI audio", "mid", "audio/midi", "Audio"),
    (0, b"FORM", None, "IFF / AIFF audio", "aiff", "audio/aiff", "Audio"),
    (0, b"#!AMR\n", None, "AMR audio", "amr", "audio/amr", "Audio"),
    (0, b".snd", None, "Sun/NeXT AU audio", "au", "audio/basic", "Audio"),
    (0, b"wvpk", None, "WavPack audio", "wv", "audio/wavpack", "Audio"),
    # Documents
    (0, b"%PDF-", None, "PDF document", "pdf", "application/pdf", "Documents"),
    (0, b"{\\rtf", None, "Rich Text Format (RTF)", "rtf", "application/rtf", "Documents"),
    (0, b"%!PS-Adobe-", None, "PostScript / EPS", "ps", "application/postscript", "Documents"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", None, "Microsoft Compound File (DOC/XLS/PPT/MSI)", "ole", "application/x-ole-storage", "Documents"),
    (0, b"SQLite format 3\x00", None, "SQLite 3 database", "sqlite", "application/x-sqlite3", "Documents"),
    (0, b"PAR1", None, "Apache Parquet", "parquet", "application/vnd.apache.parquet", "Documents"),
    (0, b"<?xml", None, "XML document", "xml", "application/xml", "Documents"),
    (0, b"<!DOCTYPE html", None, "HTML document", "html", "text/html", "Documents"),
    (0, b"<html", None, "HTML document", "html", "text/html", "Documents"),
    (0, b"<svg", None, "SVG vector image", "svg", "image/svg+xml", "Images"),
    # Applications
    (0, b"\x7fELF", None, "ELF executable / shared object", "elf", "application/x-elf", "Applications"),
    (0, b"MZ", None, "DOS / PE executable (EXE/DLL)", "exe", "application/x-dosexec", "Applications"),
    (0, b"\xfe\xed\xfa\xce", None, "Mach-O 32-bit (Big Endian)", "macho", "application/x-mach-binary", "Applications"),
    (0, b"\xce\xfa\xed\xfe", None, "Mach-O 32-bit (Little Endian)", "macho", "application/x-mach-binary", "Applications"),
    (0, b"\xfe\xed\xfa\xcf", None, "Mach-O 64-bit (Big Endian)", "macho", "application/x-mach-binary", "Applications"),
    (0, b"\xcf\xfa\xed\xfe", None, "Mach-O 64-bit (Little Endian)", "macho", "application/x-mach-binary", "Applications"),
    (0, b"\xca\xfe\xba\xbe", None, "Java Class / Mach-O Fat Binary", "class", "application/java-vm", "Applications"),
    (0, b"dex\n", None, "Android Dalvik Executable (DEX)", "dex", "application/vnd.android.dex", "Applications"),
    (0, b"\x00asm", None, "WebAssembly binary (WASM)", "wasm", "application/wasm", "Applications"),
    (0, b"FWS", None, "Adobe Flash (SWF uncompressed)", "swf", "application/x-shockwave-flash", "Applications"),
    (0, b"CWS", None, "Adobe Flash (SWF zlib)", "swf", "application/x-shockwave-flash", "Applications"),
    (0, b"ZWS", None, "Adobe Flash (SWF LZMA)", "swf", "application/x-shockwave-flash", "Applications"),
    (0, b"#!", None, "Unix Shebang Script", "sh", "text/x-shellscript", "Applications"),
    (0, b"\x1bLua", None, "Lua compiled bytecode", "luac", "application/x-lua-bytecode", "Applications"),
    # Archives
    (0, b"PK\x03\x04", None, "ZIP archive (or OOXML/JAR/APK)", "zip", "application/zip", "Archives"),
    (0, b"PK\x05\x06", None, "ZIP archive (empty)", "zip", "application/zip", "Archives"),
    (0, b"\x1f\x8b\x08", None, "GZIP compressed data", "gz", "application/gzip", "Archives"),
    (0, b"BZh", None, "BZIP2 compressed data", "bz2", "application/x-bzip2", "Archives"),
    (0, b"\xfd7zXZ\x00", None, "XZ compressed data", "xz", "application/x-xz", "Archives"),
    (0, b"7z\xbc\xaf\x27\x1c", None, "7-Zip archive", "7z", "application/x-7z-compressed", "Archives"),
    (0, b"Rar!\x1a\x07\x00", None, "RAR archive (v4)", "rar", "application/vnd.rar", "Archives"),
    (0, b"Rar!\x1a\x07\x01\x00", None, "RAR archive (v5)", "rar", "application/vnd.rar", "Archives"),
    (0, b"\x28\xb5\x2f\xfd", None, "Zstandard compressed data", "zst", "application/zstd", "Archives"),
    (0, b"\x04\"M\x18", None, "LZ4 frame", "lz4", "application/x-lz4", "Archives"),
    (257, b"ustar", None, "POSIX TAR archive", "tar", "application/x-tar", "Archives"),
    (0, b"MSCF", None, "Microsoft Cabinet (CAB)", "cab", "application/vnd.ms-cab-compressed", "Archives"),
    (0, b"!<arch>\n", None, "Unix AR / Debian DEB archive", "ar", "application/x-archive", "Archives"),
    (0, b"\xed\xab\xee\xdb", None, "RPM package", "rpm", "application/x-rpm", "Archives"),
    (0, b"xar!", None, "XAR archive", "xar", "application/x-xar", "Archives"),
    (0, b"070701", None, "CPIO archive (new ASCII)", "cpio", "application/x-cpio", "Archives"),
    (0, b"\x78\x9c", None, "Zlib compressed stream (default)", "zlib", "application/zlib", "Archives"),
    (0, b"\x78\xda", None, "Zlib compressed stream (best)", "zlib", "application/zlib", "Archives"),
    # Miscellaneous
    (0, b"\xd4\xc3\xb2\xa1", None, "PCAP capture (Little Endian)", "pcap", "application/vnd.tcpdump.pcap", "Miscellaneous"),
    (0, b"\xa1\xb2\xc3\xd4", None, "PCAP capture (Big Endian)", "pcap", "application/vnd.tcpdump.pcap", "Miscellaneous"),
    (0, b"\x0a\x0d\x0d\x0a", None, "PCAP-NG capture", "pcapng", "application/x-pcapng", "Miscellaneous"),
    (0, b"-----BEGIN ", None, "PEM encoded key/certificate/message", "pem", "application/x-pem-file", "Miscellaneous"),
    (0, b"wOFF", None, "WOFF font", "woff", "font/woff", "Miscellaneous"),
    (0, b"wOF2", None, "WOFF2 font", "woff2", "font/woff2", "Miscellaneous"),
    (0, b"\x00\x01\x00\x00", None, "TrueType Font (TTF)", "ttf", "font/ttf", "Miscellaneous"),
    (0, b"OTTO", None, "OpenType Font (OTF)", "otf", "font/otf", "Miscellaneous"),
    (0, b"BLENDER", None, "Blender 3D scene", "blend", "application/x-blender", "Miscellaneous"),
    (0, b"LUKS\xba\xbe", None, "LUKS encrypted volume", "luks", "application/x-luks", "Miscellaneous"),
    (0, b"bplist00", None, "Apple Binary Property List", "plist", "application/x-plist", "Miscellaneous"),
    (0, b"regf", None, "Windows Registry Hive", "dat", "application/x-ms-registry", "Miscellaneous"),
    (0, b"EVTX", None, "Windows Event Log (EVTX)", "evtx", "application/x-ms-evtx", "Miscellaneous"),
    (128, b"DICM", None, "DICOM medical image", "dcm", "application/dicom", "Images"),
    (0x8001, b"CD001", None, "ISO 9660 disc image", "iso", "application/x-iso9660-image", "Archives"),
]


def _refine_signature(b, off, name, ext, mime, cat):
    """Inspect container sub-headers (RIFF, ftyp, ZIP, EBML, MZ, BM) to avoid false positives."""
    if off == 0 and b.startswith(b"RIFF") and len(b) >= 12:
        sub = b[8:12]
        if sub == b"WAVE":
            return "WAV audio (RIFF)", "wav", "audio/wav", "Audio"
        if sub == b"AVI ":
            return "AVI video (RIFF)", "avi", "video/x-msvideo", "Video"
        if sub == b"WEBP":
            return "WebP image (RIFF)", "webp", "image/webp", "Images"
        return f"RIFF container ({sub.decode('ascii', 'replace')})", "riff", "application/octet-stream", "Miscellaneous"
    if off == 0 and len(b) >= 12 and b[4:8] == b"ftyp":
        brand = b[8:12]
        if brand in (b"heic", b"heix", b"mif1", b"msf1"):
            return "HEIC/HEIF image", "heic", "image/heic", "Images"
        if brand in (b"avif", b"avis"):
            return "AVIF image", "avif", "image/avif", "Images"
        if brand in (b"M4A ", b"M4B "):
            return "M4A audio (MP4)", "m4a", "audio/mp4", "Audio"
        if brand == b"qt  ":
            return "QuickTime movie (MOV)", "mov", "video/quicktime", "Video"
        return f"MP4 / ISO Base Media ({brand.decode('ascii', 'replace')})", "mp4", "video/mp4", "Video"
    if name.startswith("ZIP archive") and off + 30 <= len(b):
        if b"word/" in b[:4096]:
            return "Microsoft Word (DOCX)", "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "Documents"
        if b"xl/" in b[:4096]:
            return "Microsoft Excel (XLSX)", "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Documents"
        if b"ppt/" in b[:4096]:
            return "Microsoft PowerPoint (PPTX)", "pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "Documents"
        if b"AndroidManifest.xml" in b[:4096]:
            return "Android Package (APK)", "apk", "application/vnd.android.package-archive", "Applications"
        if b"META-INF/MANIFEST.MF" in b[:4096]:
            return "Java Archive (JAR)", "jar", "application/java-archive", "Applications"
        if b"mimetypeapplication/epub+zip" in b[:256]:
            return "EPUB eBook", "epub", "application/epub+zip", "Documents"
    if name.startswith("Matroska") and b"webm" in b[:64].lower():
        return "WebM video", "webm", "video/webm", "Video"
    if name.startswith("Ogg") and b"OpusHead" in b[:64]:
        return "Ogg Opus audio", "opus", "audio/opus", "Audio"
    if ext == "exe" and off + 0x40 <= len(b):
        pe_off = struct.unpack_from("<I", b, off + 0x3C)[0]
        if off + pe_off + 4 <= len(b) and b[off + pe_off:off + pe_off + 4] == b"PE\x00\x00":
            return "PE32/PE32+ Windows executable", "exe", "application/vnd.microsoft.portable-executable", "Applications"
    return name, ext, mime, cat


def _enabled_cats(args):
    cats = set()
    names = ["Images", "Video", "Audio", "Documents", "Applications", "Archives", "Miscellaneous"]
    for i, cname in enumerate(names):
        if _to_bool(args[i], True):
            cats.add(cname)
    return cats


@register("Detect File Type")
def op_detect_file_type(data: str, args: list) -> str:
    a = normalize_args("Detect File Type", args)
    enabled = _enabled_cats(a)
    b = _bin_bytes(data)
    if not b:
        return "No input data."

    matches = []
    # Check dynamic container types first (RIFF, ftyp)
    if len(b) >= 12 and (b.startswith(b"RIFF") or b[4:8] == b"ftyp"):
        nm, ext, mime, cat = _refine_signature(b, 0, "", "", "", "")
        if cat in enabled:
            matches.append((nm, ext, mime, cat, 0))

    # Check static signature table
    for off, sig, _, nm, ext, mime, cat in _FILE_SIGNATURES:
        if len(b) >= off + len(sig) and b[off:off + len(sig)] == sig:
            r_nm, r_ext, r_mime, r_cat = _refine_signature(b, off, nm, ext, mime, cat)
            if r_cat in enabled:
                matches.append((r_nm, r_ext, r_mime, r_cat, off))

    # Fallback: UTF-8/UTF-16 BOM or plain ASCII/UTF-8 text
    if not matches and "Documents" in enabled:
        if b.startswith(b"\xef\xbb\xbf"):
            matches.append(("UTF-8 text with BOM", "txt", "text/plain", "Documents", 0))
        elif b.startswith((b"\xff\xfe", b"\xfe\xff")):
            matches.append(("UTF-16 text with BOM", "txt", "text/plain", "Documents", 0))
        elif b.lstrip().startswith((b"{", b"[")):
            try:
                json.loads(b.decode("utf-8"))
                matches.append(("JSON data", "json", "application/json", "Documents", 0))
            except Exception:
                pass

    if not matches:
        return "Unknown file type."

    # Deduplicate keeping most specific (longest signature / earliest)
    seen = set()
    lines = []
    for nm, ext, mime, cat, off in matches:
        key = (nm, ext, off)
        if key in seen:
            continue
        seen.add(key)
        lines.append(
            f"File type: {nm}\n"
            f"Extension: {ext}\n"
            f"MIME type: {mime}\n"
            f"Category:  {cat}\n"
            f"Offset:    0x{off:x} ({off})"
        )
    return "\n\n".join(lines)


def _scan_embedded(b, enabled):
    hits = []
    n = len(b)

    pos = 0
    while True:
        idx = b.find(b"RIFF", pos)
        if idx < 0:
            break
        if idx + 12 <= n and b[idx + 8:idx + 12] in (b"WAVE", b"AVI ", b"WEBP"):
            sz = struct.unpack_from("<I", b, idx + 4)[0] + 8
            nm, ext, mime, cat = _refine_signature(b[idx:idx + 16], 0, "", "", "", "")
            if cat in enabled:
                hits.append((idx, nm, ext, mime, cat, min(sz, n - idx)))
        pos = idx + 4

    for off_req, sig, _, nm, ext, mime, cat in _FILE_SIGNATURES:
        if off_req != 0 or len(sig) < 3:
            if sig == b"BM" and "Images" in enabled:
                p = 0
                while True:
                    idx = b.find(b"BM", p)
                    if idx < 0:
                        break
                    if idx + 26 <= n:
                        fsz = struct.unpack_from("<I", b, idx + 2)[0]
                        dib_sz = struct.unpack_from("<I", b, idx + 14)[0]
                        if dib_sz in (12, 40, 52, 56, 108, 124) and 26 <= fsz <= n - idx:
                            hits.append((idx, "BMP image", "bmp", "image/bmp", "Images", fsz))
                    p = idx + 2
            elif sig == b"MZ" and "Applications" in enabled:
                p = 0
                while True:
                    idx = b.find(b"MZ", p)
                    if idx < 0:
                        break
                    if idx + 0x40 <= n:
                        pe_off = struct.unpack_from("<I", b, idx + 0x3C)[0]
                        if 0x40 <= pe_off < 0x1000 and idx + pe_off + 4 <= n and b[idx + pe_off:idx + pe_off + 4] == b"PE\x00\x00":
                            hits.append((idx, "PE executable", "exe", "application/vnd.microsoft.portable-executable", "Applications", None))
                    p = idx + 2
            continue

        if sig in (b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xe2", b"\xff\xd8\xff\xdb"):
            continue  # handled by \xff\xd8\xff

        p = 0
        while True:
            idx = b.find(sig, p)
            if idx < 0:
                break
            valid = True
            est_sz = None
            if sig == b"\xff\xd8\xff":
                if idx + 4 >= n or b[idx + 3] not in (0xE0, 0xE1, 0xE2, 0xDB, 0xC0, 0xC4, 0xEE, 0xFE):
                    valid = False
                else:
                    eoi = b.find(b"\xff\xd9", idx + 4)
                    if eoi >= 0:
                        est_sz = (eoi + 2) - idx
            elif sig == b"\x89PNG\r\n\x1a\n":
                iend = b.find(b"IEND\xaeB`\x82", idx + 8)
                if iend >= 0:
                    est_sz = (iend + 8) - idx
            elif sig in (b"GIF87a", b"GIF89a"):
                term = b.find(b"\x00\x3b", idx + 6)
                if term >= 0:
                    est_sz = (term + 2) - idx
            elif sig == b"PK\x03\x04":
                if idx + 30 > n:
                    valid = False
                else:
                    fn_len = struct.unpack_from("<H", b, idx + 26)[0]
                    if fn_len == 0 or fn_len > 512 or idx + 30 + fn_len > n:
                        valid = False
                    else:
                        eocd = b.find(b"PK\x05\x06", idx + 30 + fn_len)
                        if eocd >= 0:
                            est_sz = (eocd + 22) - idx
            elif sig == b"%PDF-":
                eof = b.find(b"%%EOF", idx + 5)
                if eof >= 0:
                    est_sz = (eof + 5) - idx
            elif sig in (b"\x78\x9c", b"\x78\xda"):
                try:
                    if len(zlib.decompressobj().decompress(b[idx:idx + 65536])) < 4:
                        valid = False
                except Exception:
                    valid = False
            elif sig == b"ID3":
                if idx + 10 > n or any(x >= 0x80 for x in b[idx + 6:idx + 10]):
                    valid = False

            if valid:
                r_nm, r_ext, r_mime, r_cat = _refine_signature(b[idx:min(n, idx + 4096)], 0, nm, ext, mime, cat)
                if r_cat in enabled:
                    hits.append((idx, r_nm, r_ext, r_mime, r_cat, est_sz))
            p = idx + max(1, len(sig))

    hits.sort(key=lambda x: x[0])
    dedup = []
    seen_off = set()
    for h in hits:
        if h[0] not in seen_off:
            seen_off.add(h[0])
            dedup.append(h)
    return dedup


@register("Scan for Embedded Files")
def op_scan_embedded_files(data: str, args: list) -> str:
    a = normalize_args("Scan for Embedded Files", args)
    b = _bin_bytes(data)
    if not b:
        return "No input data."
    dedup = _scan_embedded(b, _enabled_cats(a))
    if not dedup:
        return "No embedded files found."
    lines = [
        f"Found {len(dedup)} embedded file signature(s):\n",
        f"{'Offset (Hex)':<14} {'Offset (Dec)':<12} {'Size':<10} {'Category':<14} {'Description'}",
        "-" * 78,
    ]
    for off, nm, ext, mime, cat, sz in dedup:
        sz_s = str(sz) if sz is not None else "unknown"
        lines.append(f"0x{off:08X}    {off:<12} {sz_s:<10} {cat:<14} {nm} (.{ext}, {mime})")
    return "\n".join(lines)


# --- Pure-Python YARA Rule Engine ---

def _yara_strip_comments(src):
    out = []
    i = 0
    n = len(src)
    in_str = False
    in_re = False
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif in_re:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == "/":
                in_re = False
            i += 1
        else:
            if c == '"':
                in_str = True
                out.append(c)
                i += 1
            elif c == "/" and i + 1 < n and src[i + 1] == "/":
                while i < n and src[i] != "\n":
                    i += 1
            elif c == "/" and i + 1 < n and src[i + 1] == "*":
                i += 2
                while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                    i += 1
                i += 2
            elif c == "/" and (not out or out[-1] in " \t\n=:,("):
                in_re = True
                out.append(c)
                i += 1
            else:
                out.append(c)
                i += 1
    return "".join(out)


def _yara_hex_to_regex(hex_body):
    """Compile YARA hex string `{ AA BB ?? [1-4] ( CC | DD ) }` to a bytes regex pattern."""
    tokens = re.findall(r"\[[^\]]*\]|\(|\)|\||[0-9a-fA-F?]{2}", hex_body)
    parts = []
    for tok in tokens:
        if tok == "??":
            parts.append(b".")
        elif tok in ("(", ")", "|"):
            parts.append(tok.encode("ascii"))
        elif tok.startswith("[") and tok.endswith("]"):
            inner = tok[1:-1].strip()
            if "-" in inner:
                lo, hi = inner.split("-", 1)
                lo_s = lo.strip() or "0"
                hi_s = hi.strip()
                parts.append(f".{{{lo_s},{hi_s}}}".encode("ascii"))
            else:
                parts.append(f".{{{inner}}}".encode("ascii"))
        elif "?" in tok:
            # Half-byte wildcard e.g. A? or ?B
            if tok[0] == "?" and tok[1] != "?":
                nib = int(tok[1], 16)
                opts = b"|".join(re.escape(bytes([(hi << 4) | nib])) for hi in range(16))
                parts.append(b"(?:" + opts + b")")
            elif tok[1] == "?" and tok[0] != "?":
                nib = int(tok[0], 16)
                opts = b"|".join(re.escape(bytes([(nib << 4) | lo])) for lo in range(16))
                parts.append(b"(?:" + opts + b")")
            else:
                parts.append(b".")
        else:
            val = bytes([int(tok, 16)])
            parts.append(re.escape(val))
    return re.compile(b"".join(parts), re.DOTALL)


def _yara_compile_string(defn):
    defn = defn.strip()
    patterns = []
    fullword = False
    if defn.startswith("{"):
        end = defn.rfind("}")
        body = defn[1:end] if end > 0 else defn[1:]
        patterns.append(_yara_hex_to_regex(body))
        return patterns, False
    if defn.startswith("/"):
        i = 1
        while i < len(defn):
            if defn[i] == "\\":
                i += 2
                continue
            if defn[i] == "/":
                break
            i += 1
        pat_str = defn[1:i]
        mods = defn[i + 1:].strip().split()
        flags = 0
        if mods and not mods[0].startswith(("nocase", "wide", "ascii", "fullword")):
            flag_str = mods[0]
            if "i" in flag_str:
                flags |= re.IGNORECASE
            if "s" in flag_str:
                flags |= re.DOTALL
            if "m" in flag_str:
                flags |= re.MULTILINE
        if "nocase" in mods:
            flags |= re.IGNORECASE
        if "fullword" in mods:
            fullword = True
        patterns.append(re.compile(pat_str.encode("latin-1"), flags))
        return patterns, fullword
    if defn.startswith('"'):
        out = bytearray()
        i = 1
        while i < len(defn):
            c = defn[i]
            if c == "\\" and i + 1 < len(defn):
                nx = defn[i + 1]
                if nx == "n":
                    out.append(10); i += 2; continue
                if nx == "r":
                    out.append(13); i += 2; continue
                if nx == "t":
                    out.append(9); i += 2; continue
                if nx == "x" and i + 3 < len(defn):
                    out.append(int(defn[i + 2:i + 4], 16)); i += 4; continue
                out.extend(nx.encode("latin-1")); i += 2; continue
            if c == '"':
                i += 1
                break
            out.extend(c.encode("latin-1"))
            i += 1
        raw = bytes(out)
        mods = defn[i:].strip().lower().split()
        flags = re.IGNORECASE if "nocase" in mods else 0
        fullword = "fullword" in mods
        use_wide = "wide" in mods
        use_ascii = "ascii" in mods or not use_wide
        if use_ascii:
            patterns.append(re.compile(re.escape(raw), flags))
        if use_wide:
            wide_b = b"".join(bytes([ch, 0]) for ch in raw)
            patterns.append(re.compile(re.escape(wide_b), flags))
        if any(m.startswith("xor") for m in mods):
            for k in range(1, 256):
                xb = bytes(ch ^ k for ch in raw)
                patterns.append(re.compile(re.escape(xb), flags))
        if "base64" in mods:
            for shift in range(3):
                b64 = base64.b64encode(b"\x00" * shift + raw)
                patterns.append(re.compile(re.escape(b64)))
        return patterns, fullword
    return patterns, False


def _yara_parse_rules(src):
    clean = _yara_strip_comments(src)
    rules = []
    pos = 0
    n = len(clean)
    rule_hdr = re.compile(r"(?:(?:global|private)\s+)*rule\s+([A-Za-z_]\w*)(?:\s*:\s*([^{]+))?\s*\{", re.M)
    while pos < n:
        m = rule_hdr.search(clean, pos)
        if not m:
            break
        name = m.group(1)
        tags = [t.strip() for t in (m.group(2) or "").split() if t.strip()]
        # Find matching brace respecting strings & regexes
        i = m.end()
        depth = 1
        in_str = False
        while i < n and depth > 0:
            c = clean[i]
            if in_str:
                if c == "\\":
                    i += 2; continue
                if c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
            i += 1
        body = clean[m.end():i - 1]
        pos = i

        # Split sections meta:, strings:, condition: (works for both multi-line and single-line rules)
        sec_matches = []
        j = 0
        blen = len(body)
        in_q = False
        in_rx = False
        in_hx = False
        while j < blen:
            ch = body[j]
            if in_q:
                if ch == "\\":
                    j += 2; continue
                if ch == '"':
                    in_q = False
                j += 1; continue
            if in_rx:
                if ch == "\\":
                    j += 2; continue
                if ch == "/":
                    in_rx = False
                j += 1; continue
            if in_hx:
                if ch == "}":
                    in_hx = False
                j += 1; continue
            if ch == '"':
                in_q = True; j += 1; continue
            if ch == "/":
                in_rx = True; j += 1; continue
            if ch == "{":
                in_hx = True; j += 1; continue
            if (j == 0 or body[j - 1].isspace() or body[j - 1] in ";}"):
                kw_m = re.match(r"(meta|strings|condition)\s*:", body[j:])
                if kw_m:
                    sec_matches.append((kw_m.group(1), j, j + kw_m.end()))
                    j += kw_m.end()
                    continue
            j += 1

        sections = {}
        for idx, (s_name, _, s_start) in enumerate(sec_matches):
            s_end = sec_matches[idx + 1][1] if idx + 1 < len(sec_matches) else len(body)
            sections[s_name] = body[s_start:s_end].strip()

        meta = {}
        if "meta" in sections:
            for line in sections["meta"].splitlines():
                line = line.strip()
                if "=" in line:
                    k, v = line.split("=", 1)
                    meta[k.strip()] = v.strip().strip('"')

        strings = {}
        if "strings" in sections:
            s_body = sections["strings"]
            # Find each '$id =' outside quotes, regexes, and hex blocks (supports single-line & multi-line)
            decls = []
            p = 0
            slen = len(s_body)
            sq = srx = shx = False
            while p < slen:
                ch = s_body[p]
                if sq:
                    if ch == "\\":
                        p += 2; continue
                    if ch == '"':
                        sq = False
                    p += 1; continue
                if srx:
                    if ch == "\\":
                        p += 2; continue
                    if ch == "/":
                        srx = False
                    p += 1; continue
                if shx:
                    if ch == "}":
                        shx = False
                    p += 1; continue
                if ch == '"':
                    sq = True; p += 1; continue
                if ch == "/":
                    srx = True; p += 1; continue
                if ch == "{":
                    shx = True; p += 1; continue
                if ch == "$" and (p == 0 or s_body[p - 1].isspace()):
                    dm = re.match(r"(\$[A-Za-z0-9_]*)\s*=", s_body[p:])
                    if dm:
                        decls.append((dm.group(1), p, p + dm.end()))
                        p += dm.end()
                        continue
                p += 1
            for di, (sid, _, vstart) in enumerate(decls):
                vend = decls[di + 1][1] if di + 1 < len(decls) else slen
                val_expr = s_body[vstart:vend].strip()
                if val_expr:
                    pats, fw = _yara_compile_string(val_expr)
                    strings[sid] = (pats, fw)

        cond = sections.get("condition", "false").strip()
        rules.append({"name": name, "tags": tags, "meta": meta, "strings": strings, "condition": cond})
    return rules


def _yara_eval_condition(cond_str, matches_map, data_bytes):
    """Evaluate YARA condition expression cleanly."""
    all_ids = list(matches_map.keys())
    filesize = len(data_bytes)

    def _toks(s):
        pat = re.compile(
            r"0x[0-9a-fA-F]+|\d+(?:KB|MB)?|\"[^\"]*\"|\$[A-Za-z0-9_]*\*?|"
            r"#[A-Za-z0-9_]+|@[A-Za-z0-9_]+|![A-Za-z0-9_]+|"
            r"<=|>=|==|!=|<<|>>|\.\.|[().,+\-*/%&|^~<>]|"
            r"[A-Za-z_][A-Za-z0-9_.]*"
        )
        return pat.findall(s)

    tokens = _toks(cond_str)
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def consume(expected=None):
        t = peek()
        if expected is not None and t != expected:
            raise ValueError(f"Expected {expected}, got {t}")
        pos[0] += 1
        return t

    def match_set(set_toks):
        if set_toks == ["them"]:
            return all_ids
        res = []
        for st in set_toks:
            if st.endswith("*"):
                pref = st[:-1]
                res.extend([k for k in all_ids if k.startswith(pref)])
            elif st in matches_map:
                res.append(st)
        return res

    def parse_or():
        val = parse_and()
        while peek() == "or":
            consume()
            rhs = parse_and()
            val = bool(val) or bool(rhs)
        return val

    def parse_and():
        val = parse_not()
        while peek() == "and":
            consume()
            rhs = parse_not()
            val = bool(val) and bool(rhs)
        return val

    def parse_not():
        if peek() == "not":
            consume()
            return not bool(parse_not())
        return parse_rel()

    def parse_rel():
        lhs = parse_expr()
        op = peek()
        if op in ("==", "!=", "<", "<=", ">", ">="):
            consume()
            rhs = parse_expr()
            if op == "==": return lhs == rhs
            if op == "!=": return lhs != rhs
            if op == "<": return lhs < rhs
            if op == "<=": return lhs <= rhs
            if op == ">": return lhs > rhs
            if op == ">=": return lhs >= rhs
        if op == "at":
            consume()
            off = int(parse_expr())
            if isinstance(lhs, str) and lhs in matches_map:
                return any(m[0] == off for m in matches_map[lhs])
            return False
        if op == "in":
            consume()
            consume("(")
            lo = int(parse_expr())
            consume("..")
            hi = int(parse_expr())
            consume(")")
            if isinstance(lhs, str) and lhs in matches_map:
                return any(lo <= m[0] <= hi for m in matches_map[lhs])
            return False
        if isinstance(lhs, str) and lhs.startswith("$"):
            return bool(matches_map.get(lhs))
        return lhs

    def parse_expr():
        val = parse_term()
        while peek() in ("+", "-", "|", "^", "&"):
            op = consume()
            rhs = parse_term()
            if op == "+": val = int(val) + int(rhs)
            elif op == "-": val = int(val) - int(rhs)
            elif op == "|": val = int(val) | int(rhs)
            elif op == "^": val = int(val) ^ int(rhs)
            elif op == "&": val = int(val) & int(rhs)
        return val

    def parse_term():
        val = parse_atom()
        while peek() in ("*", "/", "%", "<<", ">>"):
            op = consume()
            rhs = parse_atom()
            if op == "*": val = int(val) * int(rhs)
            elif op == "/": val = int(val) // max(1, int(rhs))
            elif op == "%": val = int(val) % max(1, int(rhs))
            elif op == "<<": val = int(val) << int(rhs)
            elif op == ">>": val = int(val) >> int(rhs)
        return val

    def _read_int_fn(fn_name, off):
        if off < 0 or off >= filesize:
            return 0
        endian = ">" if fn_name.endswith("be") else "<"
        signed = fn_name.startswith("int")
        bits = 8 if "8" in fn_name else (16 if "16" in fn_name else 32)
        sz = bits // 8
        if off + sz > filesize:
            return 0
        return int.from_bytes(data_bytes[off:off + sz], "big" if endian == ">" else "little", signed=signed)

    def parse_atom():
        t = peek()
        if t is None:
            return False
        if t == "(":
            consume("(")
            v = parse_or()
            if peek() == ")":
                consume(")")
            return v
        if t in ("any", "all", "none") or (re.fullmatch(r"\d+", t) and pos[0] + 1 < len(tokens) and tokens[pos[0] + 1] == "of"):
            quant = consume()
            if peek() == "of":
                consume("of")
                if peek() == "them":
                    consume("them")
                    targets = all_ids
                elif peek() == "(":
                    consume("(")
                    items = []
                    while peek() and peek() != ")":
                        tok = consume()
                        if tok != ",":
                            items.append(tok)
                    if peek() == ")":
                        consume(")")
                    targets = match_set(items)
                else:
                    targets = match_set([consume()])
                cnt = sum(1 for k in targets if matches_map.get(k))
                if quant == "any": return cnt >= 1
                if quant == "all": return len(targets) > 0 and cnt == len(targets)
                if quant == "none": return cnt == 0
                return cnt >= int(quant)
            # fallthrough if just number
            return int(quant)
        consume()
        if t == "true": return True
        if t == "false": return False
        if t == "filesize": return filesize
        if t == "entrypoint": return 0
        if t.startswith('"') and t.endswith('"'): return t[1:-1]
        if t.lower().startswith("0x"): return int(t, 16)
        if re.fullmatch(r"\d+KB", t): return int(t[:-2]) * 1024
        if re.fullmatch(r"\d+MB", t): return int(t[:-2]) * 1024 * 1024
        if re.fullmatch(r"\d+", t): return int(t)
        if t.startswith("#"):
            sid = "$" + t[1:]
            return len(matches_map.get(sid, []))
        if t.startswith("@"):
            sid = "$" + t[1:]
            idx = 0
            if peek() == "[":
                consume("["); idx = int(parse_expr()) - 1; consume("]")
            ml = matches_map.get(sid, [])
            return ml[idx][0] if 0 <= idx < len(ml) else -1
        if t.startswith("!"):
            sid = "$" + t[1:]
            idx = 0
            if peek() == "[":
                consume("["); idx = int(parse_expr()) - 1; consume("]")
            ml = matches_map.get(sid, [])
            return ml[idx][1] if 0 <= idx < len(ml) else 0
        if t.startswith("$"):
            if peek() in ("at", "in"):
                return t
            return bool(matches_map.get(t))
        if re.fullmatch(r"u?int(?:8|16|32)(?:be|le)?", t) and peek() == "(":
            consume("(")
            off = int(parse_expr())
            if peek() == ")":
                consume(")")
            return _read_int_fn(t, off)
        if "." in t and peek() == "(":
            consume("(")
            while peek() and peek() != ")":
                consume()
            if peek() == ")":
                consume(")")
            return 0
        return 0

    if not tokens:
        return False
    res = parse_or()
    if isinstance(res, str) and res.startswith("$"):
        return bool(matches_map.get(res))
    return bool(res)


@register("YARA Rules")
def op_yara_rules(data: str, args: list) -> str:
    a = normalize_args("YARA Rules", args)
    rules_src = str(a[0] or "")
    show_strings = _to_bool(a[1], False)
    show_lengths = _to_bool(a[2], False)
    show_meta = _to_bool(a[3], False)
    show_counts = _to_bool(a[4], True)
    show_warnings = _to_bool(a[5], True)

    if not rules_src.strip():
        return "No YARA rules supplied."

    b = _bin_bytes(data)
    rules = _yara_parse_rules(rules_src)
    if not rules:
        return "No valid YARA rules parsed." if show_warnings else ""

    out_lines = []
    for rule in rules:
        matches_map = {}
        for sid, (pats, fullword) in rule["strings"].items():
            hits = []
            for pat in pats:
                for m in pat.finditer(b):
                    s_off, e_off = m.start(), m.end()
                    if fullword:
                        prev_ok = (s_off == 0) or not chr(b[s_off - 1]).isalnum()
                        next_ok = (e_off == len(b)) or not chr(b[e_off]).isalnum()
                        if not (prev_ok and next_ok):
                            continue
                    hits.append((s_off, e_off - s_off, m.group(0)))
            hits.sort(key=lambda x: x[0])
            matches_map[sid] = hits

        try:
            matched = _yara_eval_condition(rule["condition"], matches_map, b)
        except Exception as exc:
            if show_warnings:
                out_lines.append(f"Warning evaluating rule '{rule['name']}': {exc}")
            matched = False

        if matched:
            tag_str = f" [{', '.join(rule['tags'])}]" if rule["tags"] else ""
            out_lines.append(f"Rule \"{rule['name']}\"{tag_str} matched.")
            if show_meta and rule["meta"]:
                for mk, mv in rule["meta"].items():
                    out_lines.append(f"  meta {mk} = {mv}")
            if show_counts:
                total_hits = sum(len(v) for v in matches_map.values())
                out_lines.append(f"  Matches: {total_hits}")
            if show_strings or show_lengths:
                for sid, hits in matches_map.items():
                    for off, ln, raw in hits:
                        preview = raw.decode("latin-1", "replace")
                        if len(preview) > 64:
                            preview = preview[:64] + "..."
                        len_info = f" (len {ln})" if show_lengths else ""
                        out_lines.append(f"  0x{off:x}{len_info} {sid}: {preview!r}")

    if not out_lines:
        return "No rules matched."
    return "\n".join(out_lines)


@register("Remove EXIF")
def op_remove_exif(data: str, args: list) -> str:
    b = _bin_bytes(data)
    data_uri_mime = None
    if b.startswith(b"data:image/") and b";base64," in b:
        header, b64_body = b.split(b";base64,", 1)
        data_uri_mime = header[5:].decode("ascii", "ignore")
        b = base64.b64decode(b64_body)
    # JPEG: strip APP1 (EXIF/XMP), APP12, APP13 (IPTC), COM
    res = None
    if b.startswith(b"\xff\xd8"):
        out = bytearray(b"\xff\xd8")
        pos = 2
        n = len(b)
        while pos + 1 < n:
            if b[pos] != 0xFF:
                out.extend(b[pos:])
                break
            marker = b[pos + 1]
            pos += 2
            if marker == 0xD9:  # EOI
                out.extend(b"\xff\xd9")
                break
            if marker == 0x00 or (0xD0 <= marker <= 0xD7):
                out.extend(bytes((0xFF, marker)))
                continue
            if marker == 0xDA:  # SOS: rest until EOI is entropy-coded scan
                out.extend(b"\xff\xda")
                out.extend(b[pos:])
                break
            if pos + 2 > n:
                break
            seg_len = struct.unpack_from(">H", b, pos)[0]
            if seg_len < 2:
                break
            seg_end = min(n, pos + seg_len)
            # Strip APP1 (0xE1 EXIF/XMP), APP12 (0xEC), APP13 (0xED), COM (0xFE)
            if marker not in (0xE1, 0xEC, 0xED, 0xFE):
                out.extend(bytes((0xFF, marker)))
                out.extend(b[pos:seg_end])
            pos = seg_end
        res = bytes(out)
    elif b.startswith(b"\x89PNG\r\n\x1a\n"):
        # PNG: strip eXIf, tEXt, zTXt, iTXt, tIME chunks
        out = bytearray(b[:8])
        pos = 8
        n = len(b)
        while pos + 12 <= n:
            length, ctype = struct.unpack_from(">I4s", b, pos)
            chunk_end = min(n, pos + 12 + length)
            if ctype not in (b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"):
                out.extend(b[pos:chunk_end])
            pos = chunk_end
            if ctype == b"IEND":
                break
        res = bytes(out)

    if res is not None:
        if data_uri_mime:
            return f"data:{data_uri_mime};base64,{base64.b64encode(res).decode('ascii')}"
        return bytes_to_str(res)

    raise ValueError("Remove EXIF supports JPEG and PNG images.")


@register("Extract RGBA")
def op_extract_rgba(data: str, args: list) -> str:
    a = normalize_args("Extract RGBA", args)
    delim = str(a[0] if a[0] is not None else ",")
    if delim in ("Comma", "Space", "CRLF", "Line Feed", "Line feed"):
        delim = resolve_delim(delim, ",")
    else:
        delim = unescape_c(delim)
    include_alpha = _to_bool(a[1], True)

    _, _, rgba = png_decode_rgba(_bin_bytes(data))
    if include_alpha:
        vals = [str(v) for v in rgba]
    else:
        vals = []
        for i in range(0, len(rgba), 4):
            vals.append(str(rgba[i]))
            vals.append(str(rgba[i + 1]))
            vals.append(str(rgba[i + 2]))
    return delim.join(vals)


@register("View Bit Plane")
def op_view_bit_plane(data: str, args: list) -> str:
    a = normalize_args("View Bit Plane", args)
    colour = str(a[0] or "Red").lower()
    bit = _clamp(_to_int(a[1], 0), 0, 7)
    ch = {"red": 0, "r": 0, "green": 1, "g": 1, "blue": 2, "b": 2, "alpha": 3, "a": 3}.get(colour, 0)

    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    out = bytearray(w * h * 4)
    for i in range(0, len(rgba), 4):
        val = 255 if ((rgba[i + ch] >> bit) & 1) else 0
        out[i] = val
        out[i + 1] = val
        out[i + 2] = val
        out[i + 3] = 255
    return png_to_data_uri(w, h, bytes(out))


@register("Randomize Colour Palette")
def op_randomize_colour_palette(data: str, args: list) -> str:
    a = normalize_args("Randomize Colour Palette", args)
    seed_str = str(a[0] or "")
    rng = random.Random(seed_str if seed_str != "" else None)

    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    out = bytearray(len(rgba))
    cmap = {}
    for i in range(0, len(rgba), 4):
        key = (rgba[i], rgba[i + 1], rgba[i + 2])
        mapped = cmap.get(key)
        if mapped is None:
            mapped = (rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255))
            cmap[key] = mapped
        out[i] = mapped[0]
        out[i + 1] = mapped[1]
        out[i + 2] = mapped[2]
        out[i + 3] = rgba[i + 3]
    return png_to_data_uri(w, h, bytes(out))


@register("Extract LSB")
def op_extract_lsb(data: str, args: list) -> str:
    a = normalize_args("Extract LSB", args)
    ch_map = {"R": 0, "G": 1, "B": 2, "A": 3}
    pattern = [ch_map[str(p).upper()] for p in a[0:4] if str(p).upper() in ch_map]
    if not pattern:
        pattern = [0]
    order = str(a[4] or "Row").lower()
    bit = _clamp(_to_int(a[5], 0), 0, 7)

    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    out = bytearray()
    cur_byte = 0
    bit_cnt = 0

    if "col" in order:
        coords = ((x, y) for x in range(w) for y in range(h))
    else:
        coords = ((x, y) for y in range(h) for x in range(w))

    for x, y in coords:
        base = (y * w + x) * 4
        for ch in pattern:
            bval = (rgba[base + ch] >> bit) & 1
            cur_byte = (cur_byte << 1) | bval
            bit_cnt += 1
            if bit_cnt == 8:
                out.append(cur_byte)
                cur_byte = 0
                bit_cnt = 0

    return bytes_to_str(bytes(out))


_ELF_TYPES = {0: "ET_NONE (No file type)", 1: "ET_REL (Relocatable)", 2: "ET_EXEC (Executable)", 3: "ET_DYN (Shared object / PIE)", 4: "ET_CORE (Core file)"}
_ELF_MACHINES = {
    0: "None", 2: "SPARC", 3: "Intel 80386 (x86)", 4: "Motorola 68000", 8: "MIPS",
    20: "PowerPC", 21: "PowerPC 64-bit", 40: "ARM", 42: "SuperH", 50: "IA-64",
    62: "AMD x86-64", 183: "AArch64 (ARM64)", 243: "RISC-V", 247: "eBPF",
}
_ELF_OSABI = {
    0: "UNIX System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux", 6: "Solaris",
    9: "FreeBSD", 12: "OpenBSD", 64: "ARM EABI", 97: "ARM", 255: "Standalone",
}
_PT_TYPES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP", 4: "PT_NOTE",
    5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS", 0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK", 0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY",
}
_SHT_TYPES = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH",
    6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL", 11: "DYNSYM",
    14: "INIT_ARRAY", 15: "FINI_ARRAY", 0x6FFFFFF6: "GNU_HASH", 0x6FFFFFFE: "VERNEED",
    0x6FFFFFFF: "VERSYM",
}


@register("ELF Info")
def op_elf_info(data: str, args: list) -> str:
    b = _bin_bytes(data)
    if b[:4] != b"\x7fELF" and isinstance(data, str):
        st = data.strip()
        if re.fullmatch(r"[0-9a-fA-F\s]{104,}", st):
            cleaned = re.sub(r"\s+", "", st)
            if len(cleaned) % 2 == 0 and cleaned[:8].lower() == "7f454c46":
                b = bytes.fromhex(cleaned)
        elif re.fullmatch(r"[A-Za-z0-9+/=\s]{68,}", st):
            try:
                cand = base64.b64decode(re.sub(r"\s+", "", st))
                if cand[:4] == b"\x7fELF":
                    b = cand
            except Exception:
                pass
    if len(b) < 52 or b[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF header (missing 0x7F 'ELF' magic).")

    ei_class = b[4]
    ei_data = b[5]
    ei_version = b[6]
    ei_osabi = b[7]
    ei_abiversion = b[8]

    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError(f"Unsupported ELF class ({ei_class}) or endianness ({ei_data}).")

    is_64 = (ei_class == 2)
    end = "<" if ei_data == 1 else ">"

    if is_64:
        if len(b) < 64:
            raise ValueError("Truncated 64-bit ELF header.")
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            end + "HHIQQQIHHHHHH", b, 16
        )
    else:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            end + "HHIIIIIHHHHHH", b, 16
        )

    lines = [
        "=== ELF Header ===",
        f"Class:           {'ELF64 (64-bit)' if is_64 else 'ELF32 (32-bit)'}",
        f"Endianness:      {'Little Endian (2s complement)' if ei_data == 1 else 'Big Endian (2s complement)'}",
        f"ELF Version:     {ei_version}",
        f"OS/ABI:          {_ELF_OSABI.get(ei_osabi, f'0x{ei_osabi:02x}')} (ABI v{ei_abiversion})",
        f"Type:            {_ELF_TYPES.get(e_type, f'0x{e_type:04x}')}",
        f"Machine:         {_ELF_MACHINES.get(e_machine, f'0x{e_machine:04x}')}",
        f"Entry point:     0x{e_entry:x}",
        f"Flags:           0x{e_flags:x}",
        f"Header size:     {e_ehsize} bytes",
        f"Program headers: {e_phnum} (offset 0x{e_phoff:x}, entry size {e_phentsize})",
        f"Section headers: {e_shnum} (offset 0x{e_shoff:x}, entry size {e_shentsize}, shstrndx {e_shstrndx})",
    ]

    # Program Headers
    if e_phnum > 0 and e_phoff > 0 and e_phentsize >= (56 if is_64 else 32):
        lines.append("\n=== Program Headers ===")
        lines.append(f"{'Type':<18} {'Flags':<6} {'Offset':<12} {'VirtAddr':<14} {'FileSz':<10} {'MemSz':<10} {'Align'}")
        interp = None
        for idx in range(min(e_phnum, 256)):
            off = e_phoff + idx * e_phentsize
            if off + (56 if is_64 else 32) > len(b):
                break
            if is_64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(end + "IIQQQQQQ", b, off)
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(end + "IIIIIIII", b, off)
            fl = ("R" if p_flags & 4 else "-") + ("W" if p_flags & 2 else "-") + ("X" if p_flags & 1 else "-")
            pt_name = _PT_TYPES.get(p_type, f"0x{p_type:08x}")
            lines.append(f"{pt_name:<18} {fl:<6} 0x{p_offset:<10x} 0x{p_vaddr:<12x} 0x{p_filesz:<8x} 0x{p_memsz:<8x} 0x{p_align:x}")
            if p_type == 3 and p_offset + p_filesz <= len(b):
                interp = b[p_offset:p_offset + p_filesz].split(b"\x00", 1)[0].decode("utf-8", "replace")
        if interp:
            lines.append(f"Interpreter:     {interp}")

    # Section Headers
    if e_shnum > 0 and e_shoff > 0 and e_shentsize >= (64 if is_64 else 40):
        shstrtab = b""
        if e_shstrndx < e_shnum:
            str_off = e_shoff + e_shstrndx * e_shentsize
            if str_off + (64 if is_64 else 40) <= len(b):
                if is_64:
                    _, _, _, _, sh_off, sh_sz = struct.unpack_from(end + "IIQQQQ", b, str_off)
                else:
                    _, _, _, _, sh_off, sh_sz = struct.unpack_from(end + "IIIIII", b, str_off)
                if sh_off + sh_sz <= len(b):
                    shstrtab = b[sh_off:sh_off + sh_sz]

        lines.append("\n=== Section Headers ===")
        lines.append(f"{'[Nr]':<5} {'Name':<20} {'Type':<14} {'Flags':<6} {'Address':<14} {'Offset':<10} {'Size'}")
        for idx in range(min(e_shnum, 512)):
            off = e_shoff + idx * e_shentsize
            if off + (64 if is_64 else 40) > len(b):
                break
            if is_64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(end + "IIQQQQ", b, off)
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(end + "IIIIII", b, off)
            if sh_name < len(shstrtab):
                sname = shstrtab[sh_name:].split(b"\x00", 1)[0].decode("utf-8", "replace")
            else:
                sname = f"#{sh_name}"
            sfl = ("W" if sh_flags & 1 else "") + ("A" if sh_flags & 2 else "") + ("X" if sh_flags & 4 else "")
            st_name = _SHT_TYPES.get(sh_type, f"0x{sh_type:x}")
            lines.append(f"[{idx:2d}]  {sname:<20} {st_name:<14} {sfl or '-':<6} 0x{sh_addr:<12x} 0x{sh_offset:<8x} 0x{sh_size:x}")

    return "\n".join(lines)


# ===========================================================================
# 2. MULTIMEDIA (27 operations)
# ===========================================================================

def _decode_by_fmt(data, fmt):
    f = str(fmt or "Raw").strip().lower()
    if f == "hex":
        return hex_to_bytes(data)
    if f == "base64":
        s = re.sub(r"\s+", "", str(data))
        if s.startswith("data:") and ";base64," in s:
            s = s.split(";base64,", 1)[1]
        s += "=" * ((4 - len(s) % 4) % 4)
        return base64.b64decode(s)
    return _bin_bytes(data)


def _resample_rgba(rgba, w, h, nw, nh, algo="Bilinear"):
    nw = max(1, int(nw))
    nh = max(1, int(nh))
    out = bytearray(nw * nh * 4)
    nearest = "nearest" in str(algo or "").lower()
    for ny in range(nh):
        sy_f = (ny + 0.5) * h / nh - 0.5 if not nearest else ny * h / nh
        y0 = max(0, min(h - 1, int(math.floor(sy_f))))
        y1 = min(h - 1, y0 + 1)
        fy = max(0.0, sy_f - y0)
        for nx in range(nw):
            sx_f = (nx + 0.5) * w / nw - 0.5 if not nearest else nx * w / nw
            x0 = max(0, min(w - 1, int(math.floor(sx_f))))
            x1 = min(w - 1, x0 + 1)
            fx = max(0.0, sx_f - x0)
            di = (ny * nw + nx) * 4
            if nearest:
                si = (y0 * w + x0) * 4
                out[di:di + 4] = rgba[si:si + 4]
            else:
                i00 = (y0 * w + x0) * 4
                i10 = (y0 * w + x1) * 4
                i01 = (y1 * w + x0) * 4
                i11 = (y1 * w + x1) * 4
                w00 = (1.0 - fx) * (1.0 - fy)
                w10 = fx * (1.0 - fy)
                w01 = (1.0 - fx) * fy
                w11 = fx * fy
                for c in range(4):
                    v = rgba[i00 + c] * w00 + rgba[i10 + c] * w10 + rgba[i01 + c] * w01 + rgba[i11 + c] * w11
                    out[di + c] = _clamp(int(round(v)))
    return out


def _box_blur_rgba(rgba, w, h, radius):
    r = max(1, min(20, int(radius)))
    tmp = bytearray(len(rgba))
    out = bytearray(len(rgba))
    # Horizontal pass
    for y in range(h):
        row = y * w * 4
        for x in range(w):
            x0 = max(0, x - r)
            x1 = min(w - 1, x + r)
            cnt = x1 - x0 + 1
            sr = sg = sb = sa = 0
            for xx in range(x0, x1 + 1):
                i = row + xx * 4
                sr += rgba[i]; sg += rgba[i + 1]; sb += rgba[i + 2]; sa += rgba[i + 3]
            di = row + x * 4
            tmp[di] = sr // cnt
            tmp[di + 1] = sg // cnt
            tmp[di + 2] = sb // cnt
            tmp[di + 3] = sa // cnt
    # Vertical pass
    for y in range(h):
        y0 = max(0, y - r)
        y1 = min(h - 1, y + r)
        cnt = y1 - y0 + 1
        for x in range(w):
            sr = sg = sb = sa = 0
            for yy in range(y0, y1 + 1):
                i = (yy * w + x) * 4
                sr += tmp[i]; sg += tmp[i + 1]; sb += tmp[i + 2]; sa += tmp[i + 3]
            di = (y * w + x) * 4
            out[di] = sr // cnt
            out[di + 1] = sg // cnt
            out[di + 2] = sb // cnt
            out[di + 3] = sa // cnt
    return out


@register("Render Image")
def op_render_image(data: str, args: list) -> str:
    a = normalize_args("Render Image", args)
    raw = _decode_by_fmt(data, a[0])
    w, h, rgba = png_decode_rgba(raw)
    return png_to_data_uri(w, h, bytes(rgba))


@register("Generate Image")
def op_generate_image(data: str, args: list) -> str:
    a = normalize_args("Generate Image", args)
    mode = str(a[0] or "Greyscale").upper()
    scale = max(1, min(32, _to_int(a[1], 8)))
    per_row = max(1, min(2048, _to_int(a[2], 64)))
    b = _bin_bytes(data) or b"\x00"

    pixels = []
    if mode == "BITS":
        for byte in b:
            for bit in range(7, -1, -1):
                v = 255 if ((byte >> bit) & 1) else 0
                pixels.append((v, v, v, 255))
    elif mode == "GREYSCALE":
        for byte in b:
            pixels.append((byte, byte, byte, 255))
    elif mode == "RG":
        for i in range(0, len(b), 2):
            r = b[i]
            g = b[i + 1] if i + 1 < len(b) else 0
            pixels.append((r, g, 0, 255))
    elif mode == "RGB":
        for i in range(0, len(b), 3):
            r = b[i]
            g = b[i + 1] if i + 1 < len(b) else 0
            bl = b[i + 2] if i + 2 < len(b) else 0
            pixels.append((r, g, bl, 255))
    else:  # RGBA
        for i in range(0, len(b), 4):
            r = b[i]
            g = b[i + 1] if i + 1 < len(b) else 0
            bl = b[i + 2] if i + 2 < len(b) else 0
            al = b[i + 3] if i + 3 < len(b) else 255
            pixels.append((r, g, bl, al))

    w = min(per_row, len(pixels)) if len(pixels) < per_row else per_row
    h = max(1, (len(pixels) + w - 1) // w)
    sw, sh = w * scale, h * scale
    out = bytearray(sw * sh * 4)
    for idx, (r, g, bl, al) in enumerate(pixels):
        px = idx % w
        py = idx // w
        for dy in range(scale):
            row_base = ((py * scale + dy) * sw + px * scale) * 4
            for dx in range(scale):
                di = row_base + dx * 4
                out[di] = r; out[di + 1] = g; out[di + 2] = bl; out[di + 3] = al
    return png_to_data_uri(sw, sh, bytes(out))


@register("Split Colour Channels")
def op_split_colour_channels(data: str, args: list) -> str:
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    cw, ch = w * 2, h * 2
    out = bytearray(cw * ch * 4)
    for y in range(h):
        for x in range(w):
            si = (y * w + x) * 4
            r, g, b, al = rgba[si], rgba[si + 1], rgba[si + 2], rgba[si + 3]
            # Top-left: Red, Top-right: Green, Bottom-left: Blue, Bottom-right: Alpha
            tl = (y * cw + x) * 4
            tr = (y * cw + (x + w)) * 4
            bl = ((y + h) * cw + x) * 4
            br = ((y + h) * cw + (x + w)) * 4
            out[tl:tl + 4] = bytes((r, 0, 0, 255))
            out[tr:tr + 4] = bytes((0, g, 0, 255))
            out[bl:bl + 4] = bytes((0, 0, b, 255))
            out[br:br + 4] = bytes((al, al, al, 255))
    return png_to_data_uri(cw, ch, bytes(out))


@register("Rotate Image")
def op_rotate_image(data: str, args: list) -> str:
    a = normalize_args("Rotate Image", args)
    deg = _to_float(a[0], 90.0) % 360.0
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    if abs(deg) < 1e-6:
        return png_to_data_uri(w, h, bytes(rgba))
    if abs(deg - 90.0) < 1e-6:
        nw, nh = h, w
        out = bytearray(nw * nh * 4)
        for y in range(h):
            for x in range(w):
                si = (y * w + x) * 4
                di = (x * nw + (h - 1 - y)) * 4
                out[di:di + 4] = rgba[si:si + 4]
        return png_to_data_uri(nw, nh, bytes(out))
    if abs(deg - 180.0) < 1e-6:
        out = bytearray(w * h * 4)
        for y in range(h):
            for x in range(w):
                si = (y * w + x) * 4
                di = ((h - 1 - y) * w + (w - 1 - x)) * 4
                out[di:di + 4] = rgba[si:si + 4]
        return png_to_data_uri(w, h, bytes(out))
    if abs(deg - 270.0) < 1e-6:
        nw, nh = h, w
        out = bytearray(nw * nh * 4)
        for y in range(h):
            for x in range(w):
                si = (y * w + x) * 4
                di = ((w - 1 - x) * nw + y) * 4
                out[di:di + 4] = rgba[si:si + 4]
        return png_to_data_uri(nw, nh, bytes(out))

    rad = math.radians(deg)
    cos_a, sin_a = math.cos(rad), math.sin(rad)
    nw = max(1, int(math.ceil(abs(w * cos_a) + abs(h * sin_a))))
    nh = max(1, int(math.ceil(abs(w * sin_a) + abs(h * cos_a))))
    cx, cy = w / 2.0, h / 2.0
    ncx, ncy = nw / 2.0, nh / 2.0
    out = bytearray(nw * nh * 4)
    for ny in range(nh):
        dy = ny - ncy
        for nx in range(nw):
            dx = nx - ncx
            sx = int(round(dx * cos_a + dy * sin_a + cx))
            sy = int(round(-dx * sin_a + dy * cos_a + cy))
            if 0 <= sx < w and 0 <= sy < h:
                si = (sy * w + sx) * 4
                di = (ny * nw + nx) * 4
                out[di:di + 4] = rgba[si:si + 4]
    return png_to_data_uri(nw, nh, bytes(out))


@register("Resize Image")
def op_resize_image(data: str, args: list) -> str:
    a = normalize_args("Resize Image", args)
    rw = _to_float(a[0], 100.0)
    rh = _to_float(a[1], 100.0)
    unit = str(a[2] or "Pixels").lower()
    keep_aspect = _to_bool(a[3], False)
    algo = str(a[4] or "Bilinear")

    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    if "percent" in unit:
        nw = max(1, int(round(w * rw / 100.0)))
        nh = max(1, int(round(h * rh / 100.0)))
    else:
        nw = max(1, int(round(rw)))
        nh = max(1, int(round(rh)))

    if keep_aspect:
        scale = min(nw / float(w), nh / float(h))
        nw = max(1, int(round(w * scale)))
        nh = max(1, int(round(h * scale)))

    out = _resample_rgba(rgba, w, h, nw, nh, algo)
    return png_to_data_uri(nw, nh, bytes(out))


@register("Blur Image")
def op_blur_image(data: str, args: list) -> str:
    a = normalize_args("Blur Image", args)
    amt = max(1, _to_int(a[0], 5))
    btype = str(a[1] or "Fast").lower()
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    if "gaussian" in btype:
        # Three box-blur passes closely approximate a Gaussian blur
        cur = rgba
        rad = max(1, amt // 2)
        for _ in range(3):
            cur = _box_blur_rgba(cur, w, h, rad)
        return png_to_data_uri(w, h, bytes(cur))
    out = _box_blur_rgba(rgba, w, h, amt)
    return png_to_data_uri(w, h, bytes(out))


@register("Dither Image")
def op_dither_image(data: str, args: list) -> str:
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    lum = [0.299 * rgba[i] + 0.587 * rgba[i + 1] + 0.114 * rgba[i + 2] for i in range(0, len(rgba), 4)]
    for y in range(h):
        for x in range(w):
            idx = y * w + x
            old = lum[idx]
            new = 255.0 if old >= 128.0 else 0.0
            err = old - new
            lum[idx] = new
            if x + 1 < w:
                lum[idx + 1] += err * 7.0 / 16.0
            if y + 1 < h:
                if x > 0:
                    lum[idx + w - 1] += err * 3.0 / 16.0
                lum[idx + w] += err * 5.0 / 16.0
                if x + 1 < w:
                    lum[idx + w + 1] += err * 1.0 / 16.0
    out = bytearray(w * h * 4)
    for i in range(w * h):
        v = 255 if lum[i] >= 128.0 else 0
        out[i * 4] = v; out[i * 4 + 1] = v; out[i * 4 + 2] = v; out[i * 4 + 3] = rgba[i * 4 + 3]
    return png_to_data_uri(w, h, bytes(out))


def _map_rgba(data, fn):
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    out = bytearray(len(rgba))
    for i in range(0, len(rgba), 4):
        out[i:i + 4] = bytes(fn(rgba[i], rgba[i + 1], rgba[i + 2], rgba[i + 3]))
    return png_to_data_uri(w, h, bytes(out))


@register("Invert Image")
def op_invert_image(data: str, args: list) -> str:
    return _map_rgba(data, lambda r, g, b, al: (255 - r, 255 - g, 255 - b, al))


@register("Flip Image")
def op_flip_image(data: str, args: list) -> str:
    a = normalize_args("Flip Image", args)
    axis = str(a[0] or "Horizontal").lower()
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    out = bytearray(len(rgba))
    horiz = "horiz" in axis
    for y in range(h):
        for x in range(w):
            si = (y * w + x) * 4
            nx = (w - 1 - x) if horiz else x
            ny = y if horiz else (h - 1 - y)
            di = (ny * w + nx) * 4
            out[di:di + 4] = rgba[si:si + 4]
    return png_to_data_uri(w, h, bytes(out))


@register("Crop Image")
def op_crop_image(data: str, args: list) -> str:
    a = normalize_args("Crop Image", args)
    cx = _to_int(a[0], 0)
    cy = _to_int(a[1], 0)
    cw = max(1, _to_int(a[2], 10))
    ch = max(1, _to_int(a[3], 10))
    autocrop = _to_bool(a[4], False)
    tol_pct = _to_float(a[5], 0.02)
    symmetric = _to_bool(a[7], False)
    keep_border = max(0, _to_int(a[8], 0))

    w, h, rgba = png_decode_rgba(_bin_bytes(data))

    if autocrop:
        bg = (rgba[0], rgba[1], rgba[2], rgba[3])
        tol = tol_pct * 255.0
        def _is_bg(x, y):
            i = (y * w + x) * 4
            return all(abs(rgba[i + c] - bg[c]) <= tol for c in range(4))

        min_x, max_x, min_y, max_y = w, -1, h, -1
        for y in range(h):
            for x in range(w):
                if not _is_bg(x, y):
                    if x < min_x: min_x = x
                    if x > max_x: max_x = x
                    if y < min_y: min_y = y
                    if y > max_y: max_y = y
        if max_x >= min_x and max_y >= min_y:
            if symmetric:
                dx = min(min_x, w - 1 - max_x)
                dy = min(min_y, h - 1 - max_y)
                min_x, max_x = dx, w - 1 - dx
                min_y, max_y = dy, h - 1 - dy
            x0 = max(0, min_x - keep_border)
            y0 = max(0, min_y - keep_border)
            x1 = min(w, max_x + 1 + keep_border)
            y1 = min(h, max_y + 1 + keep_border)
        else:
            x0, y0, x1, y1 = 0, 0, w, h
    else:
        x0 = _clamp(cx, 0, max(0, w - 1))
        y0 = _clamp(cy, 0, max(0, h - 1))
        x1 = _clamp(x0 + cw, x0 + 1, w)
        y1 = _clamp(y0 + ch, y0 + 1, h)

    nw, nh = max(1, x1 - x0), max(1, y1 - y0)
    out = bytearray(nw * nh * 4)
    for y in range(nh):
        src_off = ((y0 + y) * w + x0) * 4
        dst_off = y * nw * 4
        out[dst_off:dst_off + nw * 4] = rgba[src_off:src_off + nw * 4]
    return png_to_data_uri(nw, nh, bytes(out))


@register("Image Brightness / Contrast")
def op_image_brightness_contrast(data: str, args: list) -> str:
    a = normalize_args("Image Brightness / Contrast", args)
    bright = _clamp(_to_float(a[0], 0.0), -100.0, 100.0) * 2.55
    contrast = _clamp(_to_float(a[1], 0.0), -100.0, 100.0) * 2.55
    factor = (259.0 * (contrast + 255.0)) / (255.0 * (259.0 - contrast)) if contrast < 259.0 else 259.0
    return _map_rgba(data, lambda r, g, b, al: (
        _clamp(int(round(factor * (r + bright - 128.0) + 128.0))),
        _clamp(int(round(factor * (g + bright - 128.0) + 128.0))),
        _clamp(int(round(factor * (b + bright - 128.0) + 128.0))),
        al,
    ))


@register("Image Opacity")
def op_image_opacity(data: str, args: list) -> str:
    a = normalize_args("Image Opacity", args)
    pct = _clamp(_to_float(a[0], 100.0), 0.0, 100.0) / 100.0
    return _map_rgba(data, lambda r, g, b, al: (r, g, b, _clamp(int(round(al * pct)))))


@register("Image Filter")
def op_image_filter(data: str, args: list) -> str:
    a = normalize_args("Image Filter", args)
    sepia = "sepia" in str(a[0] or "Greyscale").lower()
    if sepia:
        return _map_rgba(data, lambda r, g, b, al: (
            _clamp(int(round(0.393 * r + 0.769 * g + 0.189 * b))),
            _clamp(int(round(0.349 * r + 0.686 * g + 0.168 * b))),
            _clamp(int(round(0.272 * r + 0.534 * g + 0.131 * b))),
            al,
        ))
    def _grey(r, g, b, al):
        y = _clamp(int(round(0.299 * r + 0.587 * g + 0.114 * b)))
        return (y, y, y, al)
    return _map_rgba(data, _grey)


def _fit_image(data, tw, th, halign, valign, algo, cover=False, opaque_bg=False):
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    scale = max(tw / float(w), th / float(h)) if cover else min(tw / float(w), th / float(h))
    sw = max(tw if cover else 1, int(round(w * scale)))
    sh = max(th if cover else 1, int(round(h * scale)))
    if not cover:
        sw, sh = min(tw, sw), min(th, sh)
    resized = _resample_rgba(rgba, w, h, sw, sh, algo)

    out = bytearray(tw * th * 4)
    if opaque_bg:
        for i in range(3, len(out), 4):
            out[i] = 255
    ha, va = halign.lower(), valign.lower()
    if cover:
        ox = 0 if "left" in ha else (sw - tw if "right" in ha else (sw - tw) // 2)
        oy = 0 if "top" in va else (sh - th if "bottom" in va else (sh - th) // 2)
        for y in range(th):
            src_off = ((oy + y) * sw + ox) * 4
            dst_off = y * tw * 4
            out[dst_off:dst_off + tw * 4] = resized[src_off:src_off + tw * 4]
    else:
        ox = 0 if "left" in ha else (tw - sw if "right" in ha else (tw - sw) // 2)
        oy = 0 if "top" in va else (th - sh if "bottom" in va else (th - sh) // 2)
        for y in range(sh):
            src_off = y * sw * 4
            dst_off = ((oy + y) * tw + ox) * 4
            out[dst_off:dst_off + sw * 4] = resized[src_off:src_off + sw * 4]
    return png_to_data_uri(tw, th, bytes(out))


@register("Contain Image")
def op_contain_image(data: str, args: list) -> str:
    a = normalize_args("Contain Image", args)
    return _fit_image(
        data, max(1, _to_int(a[0], 100)), max(1, _to_int(a[1], 100)),
        str(a[2] or "Center"), str(a[3] or "Middle"), str(a[4] or "Bilinear"),
        cover=False, opaque_bg=_to_bool(a[5], True),
    )


@register("Cover Image")
def op_cover_image(data: str, args: list) -> str:
    a = normalize_args("Cover Image", args)
    return _fit_image(
        data, max(1, _to_int(a[0], 100)), max(1, _to_int(a[1], 100)),
        str(a[2] or "Center"), str(a[3] or "Middle"), str(a[4] or "Bilinear"),
        cover=True,
    )


@register("Image Hue/Saturation/Lightness")
def op_image_hsl(data: str, args: list) -> str:
    a = normalize_args("Image Hue/Saturation/Lightness", args)
    dh = _to_float(a[0], 0.0) / 360.0
    ds = _to_float(a[1], 0.0) / 100.0
    dl = _to_float(a[2], 0.0) / 100.0

    def _shift(r, g, b, al):
        hv, lv, sv = colorsys.rgb_to_hls(r / 255.0, g / 255.0, b / 255.0)
        nr, ng, nb = colorsys.hls_to_rgb((hv + dh) % 1.0, max(0.0, min(1.0, lv + dl)), max(0.0, min(1.0, sv + ds)))
        return (_clamp(int(round(nr * 255.0))), _clamp(int(round(ng * 255.0))), _clamp(int(round(nb * 255.0))), al)

    return _map_rgba(data, _shift)


@register("Sharpen Image")
def op_sharpen_image(data: str, args: list) -> str:
    a = normalize_args("Sharpen Image", args)
    rad = max(1, _to_int(a[0], 2))
    amt = _to_float(a[1], 1.0)
    thresh = _to_float(a[2], 10.0)

    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    blurred = _box_blur_rgba(rgba, w, h, rad)
    out = bytearray(len(rgba))
    for i in range(0, len(rgba), 4):
        for c in range(3):
            diff = rgba[i + c] - blurred[i + c]
            if abs(diff) >= thresh:
                out[i + c] = _clamp(int(round(rgba[i + c] + amt * diff)))
            else:
                out[i + c] = rgba[i + c]
        out[i + 3] = rgba[i + 3]
    return png_to_data_uri(w, h, bytes(out))


@register("Normalise Image")
def op_normalise_image(data: str, args: list) -> str:
    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    if not rgba:
        return png_to_data_uri(w, h, bytes(rgba))
    mins = [255, 255, 255]
    maxs = [0, 0, 0]
    for i in range(0, len(rgba), 4):
        for c in range(3):
            v = rgba[i + c]
            if v < mins[c]: mins[c] = v
            if v > maxs[c]: maxs[c] = v
    out = bytearray(len(rgba))
    for i in range(0, len(rgba), 4):
        for c in range(3):
            span = maxs[c] - mins[c]
            out[i + c] = int(round((rgba[i + c] - mins[c]) * 255.0 / span)) if span > 0 else rgba[i + c]
        out[i + 3] = rgba[i + 3]
    return png_to_data_uri(w, h, bytes(out))


# --- Pure-Python Baseline JPEG Encoder (ITU-T T.81) ---
_JPEG_ZIGZAG = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
]
_STD_Y_QT = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
]
_STD_C_QT = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
]
_DC_LUM_BITS = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]
_DC_LUM_VALS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
_DC_CHR_BITS = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0]
_DC_CHR_VALS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
_AC_LUM_BITS = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125]
_AC_LUM_VALS = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
    0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
]
_AC_CHR_BITS = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119]
_AC_CHR_VALS = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0,
    0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34, 0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
    0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
    0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
    0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA,
    0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
]
_DCT_COS = [[math.cos((2 * x + 1) * u * math.pi / 16.0) for x in range(8)] for u in range(8)]


def _build_huff_table(bits, vals):
    table = {}
    code = 0
    vi = 0
    for blen in range(1, 17):
        cnt = bits[blen - 1]
        for _ in range(cnt):
            table[vals[vi]] = (code, blen)
            vi += 1
            code += 1
        code <<= 1
    return table


_HT_DC_Y = _build_huff_table(_DC_LUM_BITS, _DC_LUM_VALS)
_HT_DC_C = _build_huff_table(_DC_CHR_BITS, _DC_CHR_VALS)
_HT_AC_Y = _build_huff_table(_AC_LUM_BITS, _AC_LUM_VALS)
_HT_AC_C = _build_huff_table(_AC_CHR_BITS, _AC_CHR_VALS)


def _encode_jpeg_baseline(w, h, rgba, quality=80):
    q = _clamp(int(quality), 1, 100)
    scale = (5000 // q) if q < 50 else (200 - 2 * q)
    yqt = [_clamp((v * scale + 50) // 100, 1, 255) for v in _STD_Y_QT]
    cqt = [_clamp((v * scale + 50) // 100, 1, 255) for v in _STD_C_QT]
    yqt_zz = [yqt[i] for i in _JPEG_ZIGZAG]
    cqt_zz = [cqt[i] for i in _JPEG_ZIGZAG]

    out = bytearray()
    out.extend(b"\xff\xd8")  # SOI
    out.extend(b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")  # APP0
    # DQT
    out.extend(b"\xff\xdb\x00\x43\x00" + bytes(yqt_zz))
    out.extend(b"\xff\xdb\x00\x43\x01" + bytes(cqt_zz))
    # SOF0
    out.extend(struct.pack(">HHBHHB", 0xFFC0, 17, 8, h, w, 3))
    out.extend(b"\x01\x11\x00\x02\x11\x01\x03\x11\x01")
    # DHT
    for cls_id, bits, vals in [
        (0x00, _DC_LUM_BITS, _DC_LUM_VALS),
        (0x10, _AC_LUM_BITS, _AC_LUM_VALS),
        (0x01, _DC_CHR_BITS, _DC_CHR_VALS),
        (0x11, _AC_CHR_BITS, _AC_CHR_VALS),
    ]:
        body = bytes([cls_id] + bits + vals)
        out.extend(struct.pack(">HH", 0xFFC4, 2 + len(body)) + body)
    # SOS
    out.extend(b"\xff\xda\x00\x0c\x03\x01\x00\x02\x11\x03\x11\x00\x3f\x00")

    bitbuf = [0]
    bitcnt = [0]

    def write_bits(code, nbits):
        bitbuf[0] = (bitbuf[0] << nbits) | (code & ((1 << nbits) - 1))
        bitcnt[0] += nbits
        while bitcnt[0] >= 8:
            bitcnt[0] -= 8
            byte = (bitbuf[0] >> bitcnt[0]) & 0xFF
            out.append(byte)
            if byte == 0xFF:
                out.append(0x00)

    def vli_bits(val):
        if val == 0:
            return 0, 0
        av = abs(val)
        nbits = av.bit_length()
        code = val if val > 0 else ((1 << nbits) - 1 + val)
        return code, nbits

    def encode_block(block64, qt_zz, prev_dc, dc_ht, ac_ht):
        # Separable 2D DCT
        tmp = [0.0] * 64
        for y in range(8):
            row = y * 8
            for u in range(8):
                cu = 0.7071067811865475 if u == 0 else 1.0
                s = 0.0
                for x in range(8):
                    s += block64[row + x] * _DCT_COS[u][x]
                tmp[row + u] = 0.5 * cu * s
        dct = [0.0] * 64
        for i in range(64):
            v, u = i >> 3, i & 7
            cv = 0.7071067811865475 if v == 0 else 1.0
            s = 0.0
            for y in range(8):
                s += tmp[y * 8 + u] * _DCT_COS[v][y]
            dct[i] = 0.5 * cv * s
        zz = [int(round(dct[zi] / qt_zz[k])) for k, zi in enumerate(_JPEG_ZIGZAG)]

        dc = zz[0]
        diff = dc - prev_dc
        dc_code, dc_len = vli_bits(diff)
        h_code, h_len = dc_ht[dc_len]
        write_bits(h_code, h_len)
        if dc_len:
            write_bits(dc_code, dc_len)

        end_nz = 63
        while end_nz > 0 and zz[end_nz] == 0:
            end_nz -= 1
        zero_run = 0
        for k in range(1, end_nz + 1):
            val = zz[k]
            if val == 0:
                zero_run += 1
                if zero_run == 16:
                    c16, l16 = ac_ht[0xF0]
                    write_bits(c16, l16)
                    zero_run = 0
            else:
                ac_code, ac_len = vli_bits(val)
                sym = (zero_run << 4) | ac_len
                hc, hl = ac_ht[sym]
                write_bits(hc, hl)
                write_bits(ac_code, ac_len)
                zero_run = 0
        if end_nz < 63:
            eob_c, eob_l = ac_ht[0x00]
            write_bits(eob_c, eob_l)
        return dc

    prev_y = prev_cb = prev_cr = 0
    for by in range(0, h, 8):
        for bx in range(0, w, 8):
            yb = [0.0] * 64
            cbb = [0.0] * 64
            crb = [0.0] * 64
            for dy in range(8):
                sy = min(h - 1, by + dy)
                for dx in range(8):
                    sx = min(w - 1, bx + dx)
                    pi = (sy * w + sx) * 4
                    r, g, b = rgba[pi], rgba[pi + 1], rgba[pi + 2]
                    idx = dy * 8 + dx
                    yb[idx] = 0.299 * r + 0.587 * g + 0.114 * b - 128.0
                    cbb[idx] = -0.168736 * r - 0.331264 * g + 0.5 * b
                    crb[idx] = 0.5 * r - 0.418688 * g - 0.081312 * b
            prev_y = encode_block(yb, yqt_zz, prev_y, _HT_DC_Y, _HT_AC_Y)
            prev_cb = encode_block(cbb, cqt_zz, prev_cb, _HT_DC_C, _HT_AC_C)
            prev_cr = encode_block(crb, cqt_zz, prev_cr, _HT_DC_C, _HT_AC_C)

    if bitcnt[0] > 0:
        pad = 8 - bitcnt[0]
        write_bits((1 << pad) - 1, pad)
    out.extend(b"\xff\xd9")
    return bytes(out)


def _encode_bmp_rgba(w, h, rgba):
    row_bytes = w * 4
    pixel_size = row_bytes * h
    file_size = 54 + pixel_size
    hdr = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 32, 0, pixel_size, 2835, 2835, 0, 0)
    pix = bytearray(pixel_size)
    for y in range(h):
        sy = h - 1 - y
        for x in range(w):
            si = (sy * w + x) * 4
            di = (y * w + x) * 4
            pix[di] = rgba[si + 2]
            pix[di + 1] = rgba[si + 1]
            pix[di + 2] = rgba[si]
            pix[di + 3] = rgba[si + 3]
    return hdr + dib + bytes(pix)


def _encode_tiff_rgba(w, h, rgba):
    # Little-endian uncompressed RGBA baseline TIFF
    ifd_offset = 8 + len(rgba)
    entries = [
        (256, 4, 1, w),       # ImageWidth
        (257, 4, 1, h),       # ImageLength
        (258, 3, 4, ifd_offset + 2 + 12 * 12 + 4),  # BitsPerSample -> 8,8,8,8
        (259, 3, 1, 1),       # Compression = None
        (262, 3, 1, 2),       # PhotometricInterpretation = RGB
        (273, 4, 1, 8),       # StripOffsets
        (277, 3, 1, 4),       # SamplesPerPixel = 4
        (278, 4, 1, h),       # RowsPerStrip
        (279, 4, 1, len(rgba)),  # StripByteCounts
        (284, 3, 1, 1),       # PlanarConfiguration = Chunky
        (338, 3, 1, 2),       # ExtraSamples = Unassociated alpha
    ]
    entries[2] = (258, 3, 4, ifd_offset + 2 + len(entries) * 12 + 4)
    out = bytearray(b"II*\x00" + struct.pack("<I", ifd_offset))
    out.extend(rgba)
    out.extend(struct.pack("<H", len(entries)))
    for tag, typ, cnt, val in entries:
        out.extend(struct.pack("<HHII", tag, typ, cnt, val))
    out.extend(struct.pack("<I", 0))  # Next IFD
    out.extend(struct.pack("<HHHH", 8, 8, 8, 8))
    return bytes(out)


@register("Convert Image Format")
def op_convert_image_format(data: str, args: list) -> str:
    a = normalize_args("Convert Image Format", args)
    fmt = str(a[0] or "PNG").strip().upper()
    quality = _clamp(_to_int(a[1], 80), 1, 100)
    deflate_lvl = _clamp(_to_int(a[3], 9), 0, 9)

    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    if fmt == "DATAURI":
        return png_to_data_uri(w, h, bytes(rgba))
    if fmt == "PNG":
        raw = bytearray()
        stride = w * 4
        for y in range(h):
            raw.append(0)
            raw.extend(rgba[y * stride:(y + 1) * stride])
        def _chunk(ct, cd):
            crc = binascii.crc32(ct + cd) & 0xFFFFFFFF
            return struct.pack(">I", len(cd)) + ct + cd + struct.pack(">I", crc)
        ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
        comp = zlib.compress(bytes(raw), deflate_lvl)
        png_b = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", comp) + _chunk(b"IEND", b"")
        return bytes_to_str(png_b)
    if fmt == "BMP":
        return bytes_to_str(_encode_bmp_rgba(w, h, rgba))
    if fmt == "TIFF":
        return bytes_to_str(_encode_tiff_rgba(w, h, rgba))
    if fmt == "JPEG":
        return bytes_to_str(_encode_jpeg_baseline(w, h, rgba, quality))
    if fmt == "PPM":
        rgb = bytearray()
        for i in range(0, len(rgba), 4):
            rgb.extend(rgba[i:i + 3])
        return bytes_to_str(f"P6\n{w} {h}\n255\n".encode("ascii") + bytes(rgb))
    if fmt == "SVG":
        uri = png_to_data_uri(w, h, bytes(rgba))
        return f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}"><image href="{uri}" width="{w}" height="{h}"/></svg>'
    return bytes_to_str(png_encode_rgba(w, h, bytes(rgba)))


# Compact 5x7 bitmap font for printable ASCII 32..126 (each row is 5-bit mask MSB=left)
_FONT_5X7 = {
    ' ': [0, 0, 0, 0, 0, 0, 0], '!': [4, 4, 4, 4, 0, 4, 0], '"': [10, 10, 0, 0, 0, 0, 0],
    '#': [10, 31, 10, 10, 31, 10, 0], '$': [4, 15, 20, 14, 5, 30, 4], '%': [24, 25, 2, 4, 8, 19, 3],
    '&': [12, 18, 20, 8, 21, 18, 13], "'": [4, 4, 0, 0, 0, 0, 0], '(': [2, 4, 8, 8, 8, 4, 2],
    ')': [8, 4, 2, 2, 2, 4, 8], '*': [0, 4, 21, 14, 21, 4, 0], '+': [0, 4, 4, 31, 4, 4, 0],
    ',': [0, 0, 0, 0, 4, 4, 8], '-': [0, 0, 0, 31, 0, 0, 0], '.': [0, 0, 0, 0, 0, 4, 0],
    '/': [1, 2, 2, 4, 8, 8, 16], '0': [14, 17, 19, 21, 25, 17, 14], '1': [4, 12, 4, 4, 4, 4, 14],
    '2': [14, 17, 1, 6, 8, 16, 31], '3': [31, 2, 4, 6, 1, 17, 14], '4': [2, 6, 10, 18, 31, 2, 2],
    '5': [31, 16, 30, 1, 1, 17, 14], '6': [6, 8, 16, 30, 17, 17, 14], '7': [31, 1, 2, 4, 8, 8, 8],
    '8': [14, 17, 17, 14, 17, 17, 14], '9': [14, 17, 17, 15, 1, 2, 12], ':': [0, 4, 0, 0, 4, 0, 0],
    ';': [0, 4, 0, 0, 4, 4, 8], '<': [2, 4, 8, 16, 8, 4, 2], '=': [0, 0, 31, 0, 31, 0, 0],
    '>': [8, 4, 2, 1, 2, 4, 8], '?': [14, 17, 1, 2, 4, 0, 4], '@': [14, 17, 23, 21, 23, 16, 14],
    'A': [14, 17, 17, 31, 17, 17, 17], 'B': [30, 17, 17, 30, 17, 17, 30], 'C': [14, 17, 16, 16, 16, 17, 14],
    'D': [28, 18, 17, 17, 17, 18, 28], 'E': [31, 16, 16, 30, 16, 16, 31], 'F': [31, 16, 16, 30, 16, 16, 16],
    'G': [14, 17, 16, 23, 17, 17, 15], 'H': [17, 17, 17, 31, 17, 17, 17], 'I': [14, 4, 4, 4, 4, 4, 14],
    'J': [7, 2, 2, 2, 2, 18, 12], 'K': [17, 18, 20, 24, 20, 18, 17], 'L': [16, 16, 16, 16, 16, 16, 31],
    'M': [17, 27, 21, 21, 17, 17, 17], 'N': [17, 17, 25, 21, 19, 17, 17], 'O': [14, 17, 17, 17, 17, 17, 14],
    'P': [30, 17, 17, 30, 16, 16, 16], 'Q': [14, 17, 17, 17, 21, 18, 13], 'R': [30, 17, 17, 30, 20, 18, 17],
    'S': [15, 16, 16, 14, 1, 1, 30], 'T': [31, 4, 4, 4, 4, 4, 4], 'U': [17, 17, 17, 17, 17, 17, 14],
    'V': [17, 17, 17, 17, 17, 10, 4], 'W': [17, 17, 17, 21, 21, 27, 17], 'X': [17, 17, 10, 4, 10, 17, 17],
    'Y': [17, 17, 10, 4, 4, 4, 4], 'Z': [31, 1, 2, 4, 8, 16, 31], '[': [14, 8, 8, 8, 8, 8, 14],
    '\\': [16, 8, 8, 4, 2, 2, 1], ']': [14, 2, 2, 2, 2, 2, 14], '^': [4, 10, 17, 0, 0, 0, 0],
    '_': [0, 0, 0, 0, 0, 0, 31], '`': [8, 4, 0, 0, 0, 0, 0], 'a': [0, 0, 14, 1, 15, 17, 15],
    'b': [16, 16, 22, 25, 17, 17, 30], 'c': [0, 0, 14, 16, 16, 17, 14], 'd': [1, 1, 13, 19, 17, 17, 15],
    'e': [0, 0, 14, 17, 31, 16, 14], 'f': [6, 9, 8, 28, 8, 8, 8], 'g': [0, 15, 17, 17, 15, 1, 14],
    'h': [16, 16, 22, 25, 17, 17, 17], 'i': [4, 0, 12, 4, 4, 4, 14], 'j': [2, 0, 6, 2, 2, 18, 12],
    'k': [16, 16, 18, 20, 24, 20, 18], 'l': [12, 4, 4, 4, 4, 4, 14], 'm': [0, 0, 26, 21, 21, 17, 17],
    'n': [0, 0, 22, 25, 17, 17, 17], 'o': [0, 0, 14, 17, 17, 17, 14], 'p': [0, 0, 30, 17, 30, 16, 16],
    'q': [0, 0, 15, 17, 15, 1, 1], 'r': [0, 0, 22, 25, 16, 16, 16], 's': [0, 0, 15, 16, 14, 1, 30],
    't': [8, 8, 28, 8, 8, 9, 6], 'u': [0, 0, 17, 17, 17, 19, 13], 'v': [0, 0, 17, 17, 17, 10, 4],
    'w': [0, 0, 17, 17, 21, 21, 10], 'x': [0, 0, 17, 10, 4, 10, 17], 'y': [0, 0, 17, 17, 15, 1, 14],
    'z': [0, 0, 31, 2, 4, 8, 31], '{': [6, 8, 8, 16, 8, 8, 6], '|': [4, 4, 4, 4, 4, 4, 4],
    '}': [12, 2, 2, 1, 2, 2, 12], '~': [0, 0, 8, 21, 2, 0, 0],
}


@register("Add Text To Image")
def op_add_text_to_image(data: str, args: list) -> str:
    a = normalize_args("Add Text To Image", args)
    text = str(a[0] or "")
    halign = str(a[1] or "None").lower()
    valign = str(a[2] or "None").lower()
    px = _to_int(a[3], 0)
    py = _to_int(a[4], 0)
    size = max(7, _to_int(a[5], 32))
    r = _clamp(_to_int(a[7], 255))
    g = _clamp(_to_int(a[8], 255))
    b = _clamp(_to_int(a[9], 255))
    al = _clamp(_to_int(a[10], 255))

    w, h, rgba = png_decode_rgba(_bin_bytes(data))
    out = bytearray(rgba)
    if not text:
        return png_to_data_uri(w, h, bytes(out))

    scale = max(1, int(round(size / 7.0)))
    lines = text.splitlines() or [text]
    char_adv = 6 * scale
    line_adv = 9 * scale
    text_w = max(len(ln) for ln in lines) * char_adv
    text_h = len(lines) * line_adv

    if halign == "left":
        ox = px
    elif halign == "center":
        ox = (w - text_w) // 2 + px
    elif halign == "right":
        ox = w - text_w - px
    else:
        ox = px

    if valign == "top":
        oy = py
    elif valign == "middle":
        oy = (h - text_h) // 2 + py
    elif valign == "bottom":
        oy = h - text_h - py
    else:
        oy = py

    af = al / 255.0
    for li, ln in enumerate(lines):
        ly = oy + li * line_adv
        for ci, ch in enumerate(ln):
            glyph = _FONT_5X7.get(ch, _FONT_5X7[" "])
            lx = ox + ci * char_adv
            for gy, row_mask in enumerate(glyph):
                for gx in range(5):
                    if (row_mask >> (4 - gx)) & 1:
                        for sy in range(scale):
                            yy = ly + gy * scale + sy
                            if not (0 <= yy < h):
                                continue
                            for sx in range(scale):
                                xx = lx + gx * scale + sx
                                if not (0 <= xx < w):
                                    continue
                                di = (yy * w + xx) * 4
                                out[di] = _clamp(int(round(r * af + out[di] * (1.0 - af))))
                                out[di + 1] = _clamp(int(round(g * af + out[di + 1] * (1.0 - af))))
                                out[di + 2] = _clamp(int(round(b * af + out[di + 2] * (1.0 - af))))
                                out[di + 3] = max(out[di + 3], al)
    return png_to_data_uri(w, h, bytes(out))


@register("Optical Character Recognition")
def op_ocr(data: str, args: list) -> str:
    a = normalize_args("Optical Character Recognition", args)
    show_conf = _to_bool(a[0], True)
    raw = _bin_bytes(data)
    w, h, rgba = png_decode_rgba(raw)
    png_bytes = raw if raw.startswith(b"\x89PNG") else png_encode_rgba(w, h, bytes(rgba))

    tess = shutil.which("tesseract")
    if tess:
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
                tf.write(png_bytes)
                tmp_path = tf.name
            proc = subprocess.run([tess, tmp_path, "stdout"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            txt = proc.stdout.decode("utf-8", "replace").strip()
            if proc.returncode == 0:
                return f"Confidence: N/A (tesseract CLI)\n\n{txt}" if show_conf else txt
        except Exception:
            pass
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    # Pure-Python fallback: extract embedded PNG text chunks + ASCII luminance preview
    chunks_txt = []
    if png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 12 <= len(png_bytes):
            ln, ct = struct.unpack_from(">I4s", png_bytes, pos)
            cd = png_bytes[pos + 8:pos + 8 + ln]
            pos += 12 + ln
            if ct in (b"tEXt", b"iTXt") and cd:
                chunks_txt.append(cd.replace(b"\x00", b": ").decode("utf-8", "replace"))
            elif ct == b"IEND":
                break

    # Downsample to compact ASCII preview (max 64x24)
    pw = min(64, w)
    ph = min(24, max(1, int(round(h * (pw / float(w)) * 0.5))))
    ramp = " .:-=+*#%@"
    ascii_rows = []
    for y in range(ph):
        sy = int(y * h / ph)
        row_chars = []
        for x in range(pw):
            sx = int(x * w / pw)
            i = (sy * w + sx) * 4
            lum = 0.299 * rgba[i] + 0.587 * rgba[i + 1] + 0.114 * rgba[i + 2]
            row_chars.append(ramp[int(lum * (len(ramp) - 1) / 255.0)])
        ascii_rows.append("".join(row_chars))

    out = [
        f"[OCR] Tesseract CLI not found in PATH — pure-Python image summary ({w}x{h} px).",
    ]
    if show_conf:
        out.append("Confidence: 0% (fallback mode)")
    if chunks_txt:
        out.append("Embedded PNG text chunks:\n" + "\n".join(chunks_txt))
    out.append("\nASCII Preview:\n" + "\n".join(ascii_rows))
    return "\n".join(out)


@register("Play Media")
def op_play_media(data: str, args: list) -> str:
    a = normalize_args("Play Media", args)
    b = _decode_by_fmt(data, a[0])
    if not b:
        return "No media data."

    info = [f"Size: {len(b)} bytes"]
    if b.startswith(b"RIFF") and len(b) >= 12 and b[8:12] == b"WAVE":
        info.append("Format: WAV Audio (RIFF WAVE)")
        _, fmt_info, audio_bytes, _ = _parse_wav(b)
        sr = ch = bps = 0
        if fmt_info:
            fmt_tag, ch, sr, _, _, bps = fmt_info
            info.append(f"Codec: {'PCM' if fmt_tag == 1 else f'Format 0x{fmt_tag:04x}'}, {ch} ch, {sr} Hz, {bps}-bit")
        if sr and ch and bps:
            info.append(f"Duration: {audio_bytes / float(sr * ch * (bps // 8)):.3f} s")
    elif b.startswith(b"ID3") or (len(b) >= 2 and b[0] == 0xFF and (b[1] & 0xE0) == 0xE0):
        info.append("Format: MP3 Audio")
        if b.startswith(b"ID3") and len(b) >= 10:
            ver = f"2.{b[3]}.{b[4]}"
            sz = ((b[6] & 0x7F) << 21) | ((b[7] & 0x7F) << 14) | ((b[8] & 0x7F) << 7) | (b[9] & 0x7F)
            info.append(f"ID3v{ver} tag size: {sz} bytes")
    elif b.startswith(b"fLaC"):
        info.append("Format: FLAC Audio")
        sr, ch, bps, total_samples, _ = _parse_flac(b)
        if sr or ch or bps:
            info.append(f"Stream: {ch} ch, {sr} Hz, {bps}-bit, {total_samples / float(max(1, sr)):.3f} s")
    elif b.startswith(b"OggS"):
        info.append("Format: Ogg Container")
    elif b.startswith(b"MThd") and len(b) >= 14:
        fmt_m, ntrks, division = struct.unpack_from(">HHH", b, 8)
        info.append(f"Format: MIDI (type {fmt_m}, {ntrks} tracks, division {division})")
    elif len(b) >= 12 and b[4:8] == b"ftyp":
        brand = b[8:12].decode("ascii", "replace")
        info.append(f"Format: ISO Base Media / MP4 (brand '{brand}')")
    elif b.startswith(b"\x1aE\xdf\xa3"):
        info.append("Format: Matroska / WebM Media")
    else:
        det = op_detect_file_type(bytes_to_str(b), [True] * 7)
        info.append(det)
    return "\n".join(info)


def _pdf_unescape(s_bytes):
    out = bytearray()
    i = 0
    n = len(s_bytes)
    while i < n:
        c = s_bytes[i]
        if c == 92 and i + 1 < n:  # backslash
            nx = s_bytes[i + 1]
            esc = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12, ord("("): 40, ord(")"): 41, ord("\\"): 92}
            if nx in esc:
                out.append(esc[nx]); i += 2; continue
            if 48 <= nx <= 55:
                oct_d = bytes([nx])
                j = i + 2
                while j < min(n, i + 4) and 48 <= s_bytes[j] <= 55:
                    oct_d += bytes([s_bytes[j]])
                    j += 1
                out.append(int(oct_d, 8) & 0xFF)
                i = j
                continue
            out.append(nx); i += 2; continue
        out.append(c)
        i += 1
    return out.decode("latin-1", "replace")


def _extract_pdf_text_ops(stream_bytes):
    texts = []
    # Match literal strings (...) before Tj / ' / " or inside [...] TJ
    i = 0
    n = len(stream_bytes)
    while i < n:
        if stream_bytes[i] == ord("("):
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if stream_bytes[j] == 92:
                    j += 2; continue
                if stream_bytes[j] == ord("("):
                    depth += 1
                elif stream_bytes[j] == ord(")"):
                    depth -= 1
                j += 1
            lit = stream_bytes[i + 1:j - 1]
            tail = stream_bytes[j:j + 16].lstrip()
            if tail.startswith((b"Tj", b"'", b'"')) or b"TJ" in tail:
                texts.append(_pdf_unescape(lit))
            i = j
        else:
            i += 1
    return "".join(texts)


@register("Render PDF")
def op_render_pdf(data: str, args: list) -> str:
    a = normalize_args("Render PDF", args)
    b = _decode_by_fmt(data, a[0])
    if not b.lstrip().startswith(b"%PDF-"):
        raise ValueError("Invalid PDF input (missing %PDF- header).")

    ver_m = re.search(rb"%PDF-(\d+\.\d+)", b[:64])
    ver = ver_m.group(1).decode("ascii") if ver_m else "unknown"
    pages = len(re.findall(rb"/Type\s*/Page\b(?!s)", b))

    meta_lines = [f"PDF Version: {ver}", f"Detected Pages: {max(1, pages)}", f"Size: {len(b)} bytes"]
    for key in (b"Title", b"Author", b"Subject", b"Creator", b"Producer"):
        km = re.search(rb"/" + key + rb"\s*\(([^)]{1,200})\)", b)
        if km:
            meta_lines.append(f"{key.decode('ascii')}: {_pdf_unescape(km.group(1))}")

    extracted = []
    for sm in re.finditer(rb"(<<[^>]*>>)\s*stream\r?\n(.*?)\r?\nendstream", b, re.S):
        hdr, body = sm.group(1), sm.group(2)
        if b"/FlateDecode" in hdr:
            try:
                body = zlib.decompress(body)
            except Exception:
                continue
        if b"BT" in body and (b"Tj" in body or b"TJ" in body):
            t = _extract_pdf_text_ops(body)
            if t.strip():
                extracted.append(t.strip())

    out = ["=== PDF Metadata ==="] + meta_lines
    if extracted:
        out.append("\n=== Extracted Text ===")
        out.append("\n".join(extracted))
    else:
        out.append("\n[No plain-text PDF streams extracted]")
    return "\n".join(out)


# --- Charts (Hex Density, Scatter, Series, Heatmap) ---

def _parse_chart_table(data, rec_delim_name, fld_delim_name, has_header=True):
    rsep = resolve_delim(rec_delim_name, "\n")
    fsep = resolve_delim(fld_delim_name, " ")
    lines = [ln.strip() for ln in str(data).split(rsep) if ln.strip()]
    if not lines:
        return [], []
    rows = []
    headers = []
    for idx, ln in enumerate(lines):
        parts = [p.strip() for p in (ln.split(fsep) if fsep != " " else ln.split())]
        if len(parts) == 1 and fsep == " ":
            for alt in (",", "\t", ";"):
                if alt in ln:
                    parts = [p.strip() for p in ln.split(alt)]
                    break
        if idx == 0 and has_header:
            try:
                [float(p) for p in parts]
                headers = [f"Col {j + 1}" for j in range(len(parts))]
            except ValueError:
                headers = parts
                continue
        nums = []
        ok = True
        for p in parts:
            try:
                nums.append(float(p))
            except ValueError:
                ok = False
                break
        if ok and nums:
            rows.append(nums)
    if not headers and rows:
        headers = [f"Col {j + 1}" for j in range(len(rows[0]))]
    return headers, rows


def _svg_escape(s):
    return html.escape(str(s), quote=True)


@register("Scatter chart")
def op_scatter_chart(data: str, args: list) -> str:
    a = normalize_args("Scatter chart", args)
    headers, rows = _parse_chart_table(data, a[0], a[1], _to_bool(a[2], True))
    xlbl = str(a[3] or (headers[0] if len(headers) > 0 else "X"))
    ylbl = str(a[4] or (headers[1] if len(headers) > 1 else "Y"))
    colour = str(a[5] or "dodgerblue")
    rad = max(1, _to_float(a[6], 5.0))
    if not rows or len(rows[0]) < 2:
        return "Insufficient numeric X,Y data for Scatter chart."

    xs = [r[0] for r in rows]
    ys = [r[1] for r in rows]
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    dx = (x1 - x0) or 1.0
    dy = (y1 - y0) or 1.0

    # ASCII grid 40x12
    gw, gh = 40, 12
    grid = [[" " for _ in range(gw)] for _ in range(gh)]
    for x, y in zip(xs, ys):
        gx = min(gw - 1, int((x - x0) / dx * (gw - 1)))
        gy = gh - 1 - min(gh - 1, int((y - y0) / dy * (gh - 1)))
        grid[gy][gx] = "*"

    W, H, pad = 480, 320, 44
    pts_svg = []
    for r in rows:
        cx = pad + (r[0] - x0) / dx * (W - 2 * pad)
        cy = H - pad - (r[1] - y0) / dy * (H - 2 * pad)
        pts_svg.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{rad}" fill="{_svg_escape(colour)}" opacity="0.8"/>')

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" style="background:#fff">'
        f'<line x1="{pad}" y1="{H - pad}" x2="{W - pad}" y2="{H - pad}" stroke="#333"/>'
        f'<line x1="{pad}" y1="{pad}" x2="{pad}" y2="{H - pad}" stroke="#333"/>'
        + "".join(pts_svg)
        + f'<text x="{W // 2}" y="{H - 10}" text-anchor="middle" font-size="12">{_svg_escape(xlbl)}</text>'
        + f'<text x="14" y="{H // 2}" text-anchor="middle" font-size="12" transform="rotate(-90 14,{H // 2})">{_svg_escape(ylbl)}</text>'
        + "</svg>"
    )
    ascii_box = "\n".join("|" + "".join(r) + "|" for r in grid)
    return f"Scatter Chart ({len(rows)} points, X:[{x0:.4g},{x1:.4g}], Y:[{y0:.4g},{y1:.4g}])\n{ascii_box}\n+{ '-' * gw }+\n\n{svg}"


@register("Series chart")
def op_series_chart(data: str, args: list) -> str:
    a = normalize_args("Series chart", args)
    headers, rows = _parse_chart_table(data, a[0], a[1], False)
    xlbl = str(a[2] or "Index")
    cols = [c.strip() for c in str(a[4] or "mediumseagreen, dodgerblue, tomato").split(",") if c.strip()]
    if not rows:
        return "Insufficient numeric data for Series chart."

    # Support 1D or multi-column series
    ncols = len(rows[0])
    series_list = [[r[c] for r in rows] for c in range(ncols)]
    all_v = [v for s in series_list for v in s]
    v0, v1 = min(all_v), max(all_v)
    dv = (v1 - v0) or 1.0

    sparks = "▁▂▃▄▅▆▇█"
    spark_lines = []
    for si, s in enumerate(series_list):
        bar = "".join(sparks[min(7, int((v - v0) / dv * 7.99))] for v in s[:64])
        spark_lines.append(f"Series {si + 1}: {bar}  (min={min(s):.4g}, max={max(s):.4g})")

    W, H, pad = 480, 300, 40
    polylines = []
    for si, s in enumerate(series_list):
        col = cols[si % len(cols)]
        npts = max(1, len(s) - 1)
        pts = " ".join(
            f"{pad + idx / float(npts) * (W - 2 * pad):.1f},{H - pad - (v - v0) / dv * (H - 2 * pad):.1f}"
            for idx, v in enumerate(s)
        )
        polylines.append(f'<polyline fill="none" stroke="{_svg_escape(col)}" stroke-width="2" points="{pts}"/>')

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" style="background:#fff">'
        f'<line x1="{pad}" y1="{H - pad}" x2="{W - pad}" y2="{H - pad}" stroke="#333"/>'
        f'<line x1="{pad}" y1="{pad}" x2="{pad}" y2="{H - pad}" stroke="#333"/>'
        + "".join(polylines)
        + f'<text x="{W // 2}" y="{H - 10}" text-anchor="middle" font-size="12">{_svg_escape(xlbl)}</text>'
        + "</svg>"
    )
    return "\n".join(spark_lines) + "\n\n" + svg


@register("Heatmap chart")
def op_heatmap_chart(data: str, args: list) -> str:
    a = normalize_args("Heatmap chart", args)
    headers, rows = _parse_chart_table(data, a[0], a[1], _to_bool(a[4], True))
    vbins = max(2, min(50, _to_int(a[2], 10)))
    hbins = max(2, min(50, _to_int(a[3], 10)))
    xlbl = str(a[5] or (headers[0] if len(headers) > 0 else "X"))
    ylbl = str(a[6] or (headers[1] if len(headers) > 1 else "Y"))
    if not rows or len(rows[0]) < 2:
        return "Insufficient numeric X,Y data for Heatmap chart."

    xs = [r[0] for r in rows]
    ys = [r[1] for r in rows]
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    dx = (x1 - x0) or 1.0
    dy = (y1 - y0) or 1.0

    counts = [[0] * hbins for _ in range(vbins)]
    for x, y in zip(xs, ys):
        bx = min(hbins - 1, int((x - x0) / dx * hbins))
        by = vbins - 1 - min(vbins - 1, int((y - y0) / dy * vbins))
        counts[by][bx] += 1

    max_c = max(max(r) for r in counts) or 1
    shades = " ░▒▓█"
    ascii_rows = ["".join(shades[min(4, int(c / float(max_c) * 4.99))] for c in row) for row in counts]

    W, H = 400, 400
    cw, ch = W / float(hbins), H / float(vbins)
    rects = []
    for by in range(vbins):
        for bx in range(hbins):
            alpha = counts[by][bx] / float(max_c)
            g = int(255 * (1.0 - alpha))
            rects.append(f'<rect x="{bx * cw:.1f}" y="{by * ch:.1f}" width="{cw:.1f}" height="{ch:.1f}" fill="rgb({g},{g},{g})"/>')
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" style="background:#fff">'
        + "".join(rects)
        + f'<text x="{W // 2}" y="{H - 6}" text-anchor="middle" font-size="11" fill="crimson">{_svg_escape(xlbl)} / {_svg_escape(ylbl)}</text></svg>'
    )
    return f"Heatmap ({hbins}x{vbins} bins, max density={max_c})\n" + "\n".join("|" + r + "|" for r in ascii_rows) + "\n\n" + svg


@register("Hex Density chart")
def op_hex_density_chart(data: str, args: list) -> str:
    a = normalize_args("Hex Density chart", args)
    headers, rows = _parse_chart_table(data, a[0], a[1], _to_bool(a[4], True))
    xlbl = str(a[5] or (headers[0] if len(headers) > 0 else "X"))
    ylbl = str(a[6] or (headers[1] if len(headers) > 1 else "Y"))
    if not rows or len(rows[0]) < 2:
        return "Insufficient numeric X,Y data for Hex Density chart."

    xs = [r[0] for r in rows]
    ys = [r[1] for r in rows]
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    dx = (x1 - x0) or 1.0
    dy = (y1 - y0) or 1.0

    cols, rws = 12, 8
    bins = {}
    for x, y in zip(xs, ys):
        gx = min(cols - 1, int((x - x0) / dx * cols))
        gy = min(rws - 1, int((y - y0) / dy * rws))
        bins[(gx, gy)] = bins.get((gx, gy), 0) + 1
    max_c = max(bins.values()) if bins else 1
    shades = " .:+*#@"
    ascii_lines = []
    for gy in range(rws - 1, -1, -1):
        indent = " " if (gy % 2 == 1) else ""
        ascii_lines.append(indent + " ".join(shades[min(6, int(bins.get((gx, gy), 0) / float(max_c) * 6.99))] for gx in range(cols)))

    W, H, rad = 420, 320, 18.0
    polys = []
    for (gx, gy), cnt in bins.items():
        cx = 30 + gx * rad * 1.75 + (rad * 0.87 if gy % 2 else 0)
        cy = H - 30 - gy * rad * 1.5
        alpha = cnt / float(max_c)
        g = int(240 * (1.0 - alpha))
        pts = " ".join(
            f"{cx + rad * math.cos(math.radians(60 * k + 30)):.1f},{cy + rad * math.sin(math.radians(60 * k + 30)):.1f}"
            for k in range(6)
        )
        polys.append(f'<polygon points="{pts}" fill="rgb({g},{g},{g})" stroke="#ccc"/>')
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" style="background:#fff">'
        + "".join(polys)
        + f'<text x="{W // 2}" y="{H - 8}" text-anchor="middle" font-size="11">{_svg_escape(xlbl)} vs {_svg_escape(ylbl)}</text></svg>'
    )
    return f"Hex Density Chart ({len(rows)} points, {len(bins)} active hexes, max={max_c})\n" + "\n".join(ascii_lines) + "\n\n" + svg


# ===========================================================================
# 3. OTHER (21 operations)
# ===========================================================================

def _byte_hist(b):
    counts = [0] * 256
    for byte in b:
        counts[byte] += 1
    return counts


def _alpha_hist(b):
    letters = [c for c in b.decode("latin-1").upper() if "A" <= c <= "Z"]
    return len(letters), collections.Counter(letters)


@register("Entropy")
def op_entropy(data: str, args: list) -> str:
    a = normalize_args("Entropy", args)
    vis = str(a[0] or "Shannon scale")
    b = _smart_bytes(data)
    if not b:
        return "Shannon entropy: 0\nInput length: 0 bytes"
    n = len(b)
    counts = _byte_hist(b)
    ent = -sum((c / float(n)) * math.log2(c / float(n)) for c in counts if c) or 0.0

    if vis == "Image":
        side = max(8, min(128, int(math.ceil(math.sqrt(n)))))
        out = bytearray(side * side * 4)
        for i in range(side * side):
            v = b[i] if i < n else 0
            out[i * 4] = v; out[i * 4 + 1] = v; out[i * 4 + 2] = v; out[i * 4 + 3] = 255
        return png_to_data_uri(side, side, bytes(out))

    bar_len = int(round(ent / 8.0 * 32))
    scale_bar = "[" + "#" * bar_len + "-" * (32 - bar_len) + "]"
    lines = [
        f"Shannon entropy: {ent:.16g}",
        f"Scale (0-8 bits): {scale_bar} ({ent:.2f} / 8.00)",
        f"Input length: {n} bytes ({len(set(b))} unique)",
        "- 0 represents no randomness (all bytes identical).",
        "- 8 represents maximum randomness (uniform / encrypted / compressed).",
    ]
    if "histogram" in vis.lower() or "curve" in vis.lower():
        top = sorted(((counts[i], i) for i in range(256) if counts[i]), reverse=True)[:16]
        lines.append("\nTop byte frequencies:")
        max_c = top[0][0] if top else 1
        for c, byte in top:
            ch = chr(byte) if 32 <= byte <= 126 else "."
            bl = int(round(c / float(max_c) * 20))
            lines.append(f"  0x{byte:02x} ({ch}): {'*' * bl} {c} ({c * 100.0 / n:.2f}%)")
    return "\n".join(lines)


@register("Frequency distribution")
def op_frequency_distribution(data: str, args: list) -> str:
    a = normalize_args("Frequency distribution", args)
    show_zero = _to_bool(a[0], True)
    show_ascii = _to_bool(a[1], True)
    b = _smart_bytes(data)
    n = len(b)
    counts = _byte_hist(b)

    lines = [f"Total bytes: {n}"]
    hdr = "Byte  " + ("ASCII  " if show_ascii else "") + "Count       Percent"
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for i in range(256):
        c = counts[i]
        if c == 0 and not show_zero:
            continue
        pct = (c * 100.0 / n) if n else 0.0
        asc = (chr(i) if 32 <= i <= 126 else ".") if show_ascii else ""
        asc_col = f"{asc:<7}" if show_ascii else ""
        lines.append(f"0x{i:02x}  {asc_col}{c:<11} {pct:6.2f}%")
    return "\n".join(lines)


@register("Index of Coincidence")
def op_index_of_coincidence(data: str, args: list) -> str:
    b = _smart_bytes(data)
    if not b:
        return "Index of Coincidence: 0.0"
    nl, acounts = _alpha_hist(b)
    ic_alpha = sum(f * (f - 1) for f in acounts.values()) / float(nl * (nl - 1)) if nl > 1 else 0.0

    nb = len(b)
    ic_byte = sum(f * (f - 1) for f in _byte_hist(b)) / float(nb * (nb - 1)) if nb > 1 else 0.0

    return (
        f"Index of Coincidence (A-Z): {ic_alpha:.6f}\n"
        f"Normalised IC (x26):        {ic_alpha * 26.0:.6f}\n"
        f"Byte-level IC (0-255):      {ic_byte:.6f}\n"
        f"(English text ~0.0667, random A-Z ~0.0385)"
    )


_ENG_FREQ = {
    "A": 0.08167, "B": 0.01492, "C": 0.02782, "D": 0.04253, "E": 0.12702, "F": 0.02228,
    "G": 0.02015, "H": 0.06094, "I": 0.06966, "J": 0.00153, "K": 0.00772, "L": 0.04025,
    "M": 0.02406, "N": 0.06749, "O": 0.07507, "P": 0.01929, "Q": 0.00095, "R": 0.05987,
    "S": 0.06327, "T": 0.09056, "U": 0.02758, "V": 0.00978, "W": 0.02360, "X": 0.00150,
    "Y": 0.01974, "Z": 0.00074,
}


@register("Chi Square")
def op_chi_square(data: str, args: list) -> str:
    b = _smart_bytes(data)
    if not b:
        return "Chi Square: 0.0"
    nl, acounts = _alpha_hist(b)
    chi_eng = sum(((acounts.get(ch, 0) - nl * p) ** 2) / (nl * p) for ch, p in _ENG_FREQ.items()) if nl > 0 else 0.0

    nb = len(b)
    exp_u = nb / 256.0
    chi_uni = sum(((obs - exp_u) ** 2) / exp_u for obs in _byte_hist(b)) if exp_u > 0 else 0.0

    return (
        f"Chi Square (vs English A-Z): {chi_eng:.4f} (n={nl} letters, df=25)\n"
        f"Chi Square (vs Uniform bytes): {chi_uni:.4f} (n={nb} bytes, df=255)"
    )


def _json_safe(obj):
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    if isinstance(obj, (bytes, bytearray)):
        return {"__bytes_hex__": bytes(obj).hex()}
    if isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if hasattr(plistlib, "UID") and isinstance(obj, plistlib.UID):
        return f"UID({obj.data})"
    return obj


@register("P-list Viewer")
def op_plist_viewer(data: str, args: list) -> str:
    b = _bin_bytes(data)
    if not b:
        return ""
    try:
        parsed = plistlib.loads(b)
    except Exception:
        # Try base64 if text
        s = str(data).strip()
        parsed = plistlib.loads(base64.b64decode(s))
    return json.dumps(_json_safe(parsed), indent=2, ensure_ascii=False)


# --- Pure-Python Table-Driven x86/x86-64 Disassembler ---

_X86_REGS64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
_X86_REGS32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]
_X86_REGS16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"]
_X86_REGS8 = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
_X86_REGS8_REX = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"]
_X86_CC = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"]
_ALU_OPS = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
_SHIFT_OPS = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"]


def _x86_reg_name(idx, size, has_rex=False):
    if size == 8:
        return _X86_REGS8_REX[idx & 15] if has_rex else _X86_REGS8[idx & 7]
    if size == 16:
        return _X86_REGS16[idx & 15]
    if size == 64:
        return _X86_REGS64[idx & 15]
    return _X86_REGS32[idx & 15]


def _x86_decode_modrm(b, pos, mode, op_size, rex_x=0, rex_b=0, has_rex=False):
    if pos >= len(b):
        return "?", 0, 0
    modrm = b[pos]
    mod = (modrm >> 6) & 3
    reg = (modrm >> 3) & 7
    rm = modrm & 7
    used = 1
    if mod == 3:
        return _x86_reg_name(rm | (rex_b << 3), op_size, has_rex), reg, used

    ptr = {8: "byte ptr ", 16: "word ptr ", 32: "dword ptr ", 64: "qword ptr "}.get(op_size, "")
    addr_regs = _X86_REGS64 if mode == 64 else _X86_REGS32
    base_str = ""
    if mode == 16:
        rm16 = ["bx+si", "bx+di", "bp+si", "bp+di", "si", "di", "bp", "bx"]
        if mod == 0 and rm == 6:
            disp = struct.unpack_from("<H", b, pos + 1)[0] if pos + 3 <= len(b) else 0
            used += 2
            return f"{ptr}[0x{disp:x}]", reg, used
        base_str = rm16[rm]
    else:
        if rm == 4:  # SIB
            if pos + 1 >= len(b):
                return f"{ptr}[?]", reg, used
            sib = b[pos + 1]
            used += 1
            scale = 1 << ((sib >> 6) & 3)
            s_idx = ((sib >> 3) & 7) | (rex_x << 3)
            s_base = (sib & 7) | (rex_b << 3)
            parts = []
            if not (mod == 0 and (sib & 7) == 5):
                parts.append(addr_regs[s_base])
            else:
                disp = struct.unpack_from("<i", b, pos + used)[0] if pos + used + 4 <= len(b) else 0
                used += 4
                parts.append(f"0x{disp & 0xFFFFFFFF:x}")
            if (sib >> 3) & 7 != 4:
                parts.append(f"{addr_regs[s_idx]}*{scale}" if scale > 1 else addr_regs[s_idx])
            base_str = "+".join(parts)
        elif mod == 0 and rm == 5:
            disp = struct.unpack_from("<i", b, pos + 1)[0] if pos + 5 <= len(b) else 0
            used += 4
            if mode == 64:
                return f"{ptr}[rip{disp:+d}]", reg, used
            return f"{ptr}[0x{disp & 0xFFFFFFFF:x}]", reg, used
        else:
            base_str = addr_regs[rm | (rex_b << 3)]

    if mod == 1:
        disp = struct.unpack_from("<b", b, pos + used)[0] if pos + used + 1 <= len(b) else 0
        used += 1
        disp_s = f"{disp:+d}" if disp != 0 else ""
        return f"{ptr}[{base_str}{disp_s}]", reg, used
    if mod == 2:
        disp = struct.unpack_from("<i", b, pos + used)[0] if pos + used + 4 <= len(b) else 0
        used += 4
        disp_s = f"+0x{disp:x}" if disp >= 0 else f"-0x{-disp:x}"
        return f"{ptr}[{base_str}{disp_s}]", reg, used
    return f"{ptr}[{base_str}]", reg, used


@register("Disassemble x86")
def op_disassemble_x86(data: str, args: list) -> str:
    a = normalize_args("Disassemble x86", args)
    mode = _to_int(a[0], 64)
    if mode not in (16, 32, 64):
        mode = 64
    base_ip = _to_int(a[3], 0)
    show_hex = _to_bool(a[4], True)
    show_pos = _to_bool(a[5], True)

    b = _bin_bytes(data)
    if not b:
        return ""
    lines = []
    pos = 0
    n = len(b)

    while pos < n:
        start = pos
        op_size = 16 if mode == 16 else 32
        has_rex = False
        rex_w = rex_r = rex_x = rex_b = 0
        rep_pref = ""

        # Prefixes
        while pos < n:
            pb = b[pos]
            if pb == 0x66:
                op_size = 32 if mode == 16 else 16
                pos += 1
            elif pb in (0x67, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65):
                pos += 1
            elif pb == 0xF0:
                rep_pref = "lock "; pos += 1
            elif pb == 0xF2:
                rep_pref = "repne "; pos += 1
            elif pb == 0xF3:
                rep_pref = "rep "; pos += 1
            elif mode == 64 and 0x40 <= pb <= 0x4F:
                has_rex = True
                rex_w = (pb >> 3) & 1
                rex_r = (pb >> 2) & 1
                rex_x = (pb >> 1) & 1
                rex_b = pb & 1
                if rex_w:
                    op_size = 64
                pos += 1
            else:
                break

        if pos >= n:
            lines.append(f"db 0x{b[start]:02x}")
            break

        op = b[pos]
        pos += 1
        mnem = None
        imm_sz = 4 if op_size in (32, 64) else 2
        default_sz = 64 if (mode == 64 and op_size == 32 and op in (0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x68, 0x6A, 0x8F, 0xC3, 0xE8, 0xE9, 0xEB, 0xFF)) else op_size

        def _r8(idx): return _x86_reg_name(idx, 8, has_rex)
        def _rv(idx): return _x86_reg_name(idx, op_size, has_rex)
        def _rd(idx): return _x86_reg_name(idx, default_sz, has_rex)

        if op == 0x90 and not rep_pref:
            mnem = "nop"
        elif op == 0xC3:
            mnem = "ret"
        elif op == 0xCB:
            mnem = "retf"
        elif op == 0xC9:
            mnem = "leave"
        elif op == 0xCC:
            mnem = "int3"
        elif op == 0xCD and pos < n:
            mnem = f"int 0x{b[pos]:02x}"; pos += 1
        elif op == 0xF4:
            mnem = "hlt"
        elif op in (0xF5, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD):
            mnem = {0xF5: "cmc", 0xF8: "clc", 0xF9: "stc", 0xFA: "cli", 0xFB: "sti", 0xFC: "cld", 0xFD: "std"}[op]
        elif op == 0x98:
            mnem = {16: "cbw", 32: "cwde", 64: "cdqe"}[op_size]
        elif op == 0x99:
            mnem = {16: "cwd", 32: "cdq", 64: "cqo"}[op_size]
        elif op in (0xA4, 0xA5, 0xA6, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE):
            sfx = "b" if op & 1 == 0 else ("q" if op_size == 64 else ("w" if op_size == 16 else "d"))
            base_m = {0xA4: "movs", 0xA5: "movs", 0xA6: "cmps", 0xAA: "stos", 0xAB: "stos", 0xAC: "lods", 0xAD: "lods", 0xAE: "scas"}[op]
            mnem = base_m + sfx
        elif 0x50 <= op <= 0x57:
            mnem = f"push {_rd((op & 7) | (rex_b << 3))}"
        elif 0x58 <= op <= 0x5F:
            mnem = f"pop {_rd((op & 7) | (rex_b << 3))}"
        elif mode != 64 and 0x40 <= op <= 0x47:
            mnem = f"inc {_rv(op & 7)}"
        elif mode != 64 and 0x48 <= op <= 0x4F:
            mnem = f"dec {_rv(op & 7)}"
        elif 0x91 <= op <= 0x97:
            mnem = f"xchg {_rv(0)}, {_rv((op & 7) | (rex_b << 3))}"
        elif 0xB0 <= op <= 0xB7 and pos < n:
            mnem = f"mov {_r8((op & 7) | (rex_b << 3))}, 0x{b[pos]:x}"; pos += 1
        elif 0xB8 <= op <= 0xBF:
            sz = 8 if (mode == 64 and rex_w) else imm_sz
            if pos + sz <= n:
                imm = int.from_bytes(b[pos:pos + sz], "little")
                pos += sz
                mnem = f"mov {_rv((op & 7) | (rex_b << 3))}, 0x{imm:x}"
        elif op == 0x6A and pos < n:
            imm = struct.unpack_from("<b", b, pos)[0]; pos += 1
            mnem = f"push 0x{imm & 0xFF:x}" if imm >= 0 else f"push -0x{-imm:x}"
        elif op == 0x68 and pos + imm_sz <= n:
            imm = int.from_bytes(b[pos:pos + imm_sz], "little"); pos += imm_sz
            mnem = f"push 0x{imm:x}"
        elif 0x70 <= op <= 0x7F and pos < n:
            rel = struct.unpack_from("<b", b, pos)[0]; pos += 1
            mnem = f"j{_X86_CC[op & 15]} 0x{(base_ip + pos + rel) & 0xFFFFFFFFFFFFFFFF:x}"
        elif op == 0xEB and pos < n:
            rel = struct.unpack_from("<b", b, pos)[0]; pos += 1
            mnem = f"jmp 0x{(base_ip + pos + rel) & 0xFFFFFFFFFFFFFFFF:x}"
        elif op in (0xE8, 0xE9) and pos + 4 <= n:
            rel = struct.unpack_from("<i", b, pos)[0]; pos += 4
            mnem = f"{'call' if op == 0xE8 else 'jmp'} 0x{(base_ip + pos + rel) & 0xFFFFFFFFFFFFFFFF:x}"
        elif (op & 0xC4) == 0x00 and (op & 7) < 6:
            # ALU 0x00..0x3D
            alu = _ALU_OPS[(op >> 3) & 7]
            sub = op & 7
            if sub in (0, 1, 2, 3):
                sz = 8 if sub in (0, 2) else op_size
                rm_s, reg, used = _x86_decode_modrm(b, pos, mode, sz, rex_x, rex_b, has_rex)
                pos += used
                reg_s = _x86_reg_name(reg | (rex_r << 3), sz, has_rex)
                mnem = f"{alu} {rm_s}, {reg_s}" if sub in (0, 1) else f"{alu} {reg_s}, {rm_s}"
            elif sub == 4 and pos < n:
                mnem = f"{alu} al, 0x{b[pos]:x}"; pos += 1
            elif sub == 5 and pos + imm_sz <= n:
                imm = int.from_bytes(b[pos:pos + imm_sz], "little"); pos += imm_sz
                mnem = f"{alu} {_rv(0)}, 0x{imm:x}"
        elif op in (0x80, 0x81, 0x83):
            sz = 8 if op == 0x80 else op_size
            rm_s, reg, used = _x86_decode_modrm(b, pos, mode, sz, rex_x, rex_b, has_rex)
            pos += used
            isz = 1 if op in (0x80, 0x83) else imm_sz
            if pos + isz <= n:
                imm = int.from_bytes(b[pos:pos + isz], "little", signed=(op == 0x83))
                pos += isz
                mnem = f"{_ALU_OPS[reg]} {rm_s}, 0x{imm & ((1 << (sz)) - 1):x}"
        elif op in (0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8D):
            sz = 8 if op in (0x84, 0x86, 0x88, 0x8A) else op_size
            rm_s, reg, used = _x86_decode_modrm(b, pos, mode, sz, rex_x, rex_b, has_rex)
            pos += used
            reg_s = _x86_reg_name(reg | (rex_r << 3), sz, has_rex)
            if op in (0x84, 0x85): mnem = f"test {rm_s}, {reg_s}"
            elif op in (0x86, 0x87): mnem = f"xchg {rm_s}, {reg_s}"
            elif op in (0x88, 0x89): mnem = f"mov {rm_s}, {reg_s}"
            elif op in (0x8A, 0x8B): mnem = f"mov {reg_s}, {rm_s}"
            elif op == 0x8D: mnem = f"lea {reg_s}, {rm_s}"
        elif op in (0xC6, 0xC7):
            sz = 8 if op == 0xC6 else op_size
            rm_s, reg, used = _x86_decode_modrm(b, pos, mode, sz, rex_x, rex_b, has_rex)
            pos += used
            isz = 1 if op == 0xC6 else imm_sz
            if reg == 0 and pos + isz <= n:
                imm = int.from_bytes(b[pos:pos + isz], "little"); pos += isz
                mnem = f"mov {rm_s}, 0x{imm:x}"
        elif op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
            sz = 8 if op in (0xC0, 0xD0, 0xD2) else op_size
            rm_s, reg, used = _x86_decode_modrm(b, pos, mode, sz, rex_x, rex_b, has_rex)
            pos += used
            if op in (0xD0, 0xD1): cnt_s = "1"
            elif op in (0xD2, 0xD3): cnt_s = "cl"
            else:
                cnt_s = f"0x{b[pos]:x}" if pos < n else "0"
                if pos < n: pos += 1
            mnem = f"{_SHIFT_OPS[reg]} {rm_s}, {cnt_s}"
        elif op in (0xF6, 0xF7):
            sz = 8 if op == 0xF6 else op_size
            rm_s, reg, used = _x86_decode_modrm(b, pos, mode, sz, rex_x, rex_b, has_rex)
            pos += used
            if reg in (0, 1):
                isz = 1 if op == 0xF6 else imm_sz
                if pos + isz <= n:
                    imm = int.from_bytes(b[pos:pos + isz], "little"); pos += isz
                    mnem = f"test {rm_s}, 0x{imm:x}"
            else:
                g3 = {2: "not", 3: "neg", 4: "mul", 5: "imul", 6: "div", 7: "idiv"}.get(reg)
                if g3: mnem = f"{g3} {rm_s}"
        elif op == 0xFF:
            rm_s, reg, used = _x86_decode_modrm(b, pos, mode, default_sz, rex_x, rex_b, has_rex)
            pos += used
            g5 = {0: "inc", 1: "dec", 2: "call", 4: "jmp", 6: "push"}.get(reg)
            if g5: mnem = f"{g5} {rm_s}"
        elif op == 0x0F and pos < n:
            op2 = b[pos]; pos += 1
            if op2 == 0x05: mnem = "syscall"
            elif op2 == 0x31: mnem = "rdtsc"
            elif op2 == 0x34: mnem = "sysenter"
            elif op2 == 0xA2: mnem = "cpuid"
            elif op2 == 0x1F:
                rm_s, _, used = _x86_decode_modrm(b, pos, mode, op_size, rex_x, rex_b, has_rex)
                pos += used
                mnem = f"nop {rm_s}"
            elif 0x80 <= op2 <= 0x8F and pos + 4 <= n:
                rel = struct.unpack_from("<i", b, pos)[0]; pos += 4
                mnem = f"j{_X86_CC[op2 & 15]} 0x{(base_ip + pos + rel) & 0xFFFFFFFFFFFFFFFF:x}"
            elif op2 in (0xB6, 0xB7, 0xBE, 0xBF):
                src_sz = 8 if op2 in (0xB6, 0xBE) else 16
                rm_s, reg, used = _x86_decode_modrm(b, pos, mode, src_sz, rex_x, rex_b, has_rex)
                pos += used
                mnem = f"{'movzx' if op2 in (0xB6, 0xB7) else 'movsx'} {_rv(reg | (rex_r << 3))}, {rm_s}"
            elif op2 == 0xAF:
                rm_s, reg, used = _x86_decode_modrm(b, pos, mode, op_size, rex_x, rex_b, has_rex)
                pos += used
                mnem = f"imul {_rv(reg | (rex_r << 3))}, {rm_s}"
            elif 0xC8 <= op2 <= 0xCF:
                mnem = f"bswap {_rv((op2 & 7) | (rex_b << 3))}"

        if mnem is None:
            pos = start + 1
            mnem = f"db 0x{b[start]:02x}"

        parts = []
        if show_pos:
            parts.append(f"{base_ip + start:08x}:")
        if show_hex:
            hx = b[start:pos].hex()
            parts.append(f"{hx:<16}")
        parts.append(rep_pref + mnem)
        lines.append("  ".join(parts))

    return "\n".join(lines)


# --- Pure-Python Table-Driven ARM32 / Thumb / AArch64 Disassembler ---

_ARM_CONDS = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "nv"]
_ARM_DP_OPS = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"]


def _arm_reg(r):
    return {13: "sp", 14: "lr", 15: "pc"}.get(r, f"r{r}")


def _a64_reg(r, w64=True, allow_sp=False):
    if r == 31:
        return "sp" if allow_sp else ("xzr" if w64 else "wzr")
    return f"{'x' if w64 else 'w'}{r}"


def _ror32(v, r):
    r &= 31
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF


@register("Disassemble ARM")
def op_disassemble_arm(data: str, args: list) -> str:
    a = normalize_args("Disassemble ARM", args)
    arch = str(a[0] or "ARM (32-bit)")
    mode = str(a[1] or "ARM")
    endian = "<" if "little" in str(a[2] or "Little").lower() else ">"
    base_addr = _to_int(a[3], 0)
    show_hex = _to_bool(a[4], True)
    show_pos = _to_bool(a[5], True)

    b = _bin_bytes(data)
    if not b:
        return ""
    is_64 = "64" in arch or "aarch64" in arch.lower() or "armv8" in mode.lower()
    is_thumb = (not is_64) and ("thumb" in mode.lower())

    lines = []
    pos = 0
    n = len(b)

    if is_thumb:
        while pos + 2 <= n:
            addr = base_addr + pos
            insn = struct.unpack_from(endian + "H", b, pos)[0]
            raw_b = b[pos:pos + 2]
            pos += 2
            mnem = None
            op_hi = (insn >> 11) & 0x1F
            if insn == 0xBF00:
                mnem = "nop"
            elif (insn >> 8) == 0xDF:
                mnem = f"svc #{insn & 0xFF}"
            elif (insn >> 9) == 0b1011010:  # PUSH
                rlist = [_arm_reg(i) for i in range(8) if (insn >> i) & 1]
                if (insn >> 8) & 1: rlist.append("lr")
                mnem = f"push {{{', '.join(rlist)}}}"
            elif (insn >> 9) == 0b1011110:  # POP
                rlist = [_arm_reg(i) for i in range(8) if (insn >> i) & 1]
                if (insn >> 8) & 1: rlist.append("pc")
                mnem = f"pop {{{', '.join(rlist)}}}"
            elif op_hi in (0b00100, 0b00101, 0b00110, 0b00111):
                m_op = {4: "movs", 5: "cmp", 6: "adds", 7: "subs"}[op_hi]
                rd = (insn >> 8) & 7
                mnem = f"{m_op} {_arm_reg(rd)}, #{insn & 0xFF}"
            elif op_hi == 0b11100:
                off = insn & 0x7FF
                if off & 0x400: off -= 0x800
                mnem = f"b 0x{addr + 4 + off * 2:x}"
            elif (insn >> 12) == 0xD:
                cc = (insn >> 8) & 0xF
                off = insn & 0xFF
                if off & 0x80: off -= 0x100
                mnem = f"b{_ARM_CONDS[cc]} 0x{addr + 4 + off * 2:x}"
            elif (insn >> 7) == 0b010001110:
                mnem = f"bx {_arm_reg((insn >> 3) & 0xF)}"
            elif op_hi in (0b00000, 0b00001, 0b00010):
                sop = {0: "lsls", 1: "lsrs", 2: "asrs"}[op_hi]
                mnem = f"{sop} {_arm_reg(insn & 7)}, {_arm_reg((insn >> 3) & 7)}, #{(insn >> 6) & 0x1F}"
            if mnem is None:
                mnem = f".short 0x{insn:04x}"
            parts = []
            if show_pos: parts.append(f"{addr:08x}:")
            if show_hex: parts.append(f"{raw_b.hex():<10}")
            parts.append(mnem)
            lines.append("  ".join(parts))
        return "\n".join(lines)

    while pos + 4 <= n:
        addr = base_addr + pos
        insn = struct.unpack_from(endian + "I", b, pos)[0]
        raw_b = b[pos:pos + 4]
        pos += 4
        mnem = None

        if is_64:
            if insn == 0xD503201F:
                mnem = "nop"
            elif insn == 0xD65F03C0:
                mnem = "ret"
            elif (insn & 0xFFFFFC1F) == 0xD65F0000:
                mnem = f"ret {_a64_reg((insn >> 5) & 31)}"
            elif (insn & 0xFFFFFC1F) == 0xD61F0000:
                mnem = f"br {_a64_reg((insn >> 5) & 31)}"
            elif (insn & 0xFFFFFC1F) == 0xD63F0000:
                mnem = f"blr {_a64_reg((insn >> 5) & 31)}"
            elif (insn & 0xFFE0001F) == 0xD4000001:
                mnem = f"svc #0x{(insn >> 5) & 0xFFFF:x}"
            elif (insn & 0xFFE0001F) == 0xD4200000:
                mnem = f"brk #0x{(insn >> 5) & 0xFFFF:x}"
            elif (insn >> 26) in (0b000101, 0b100101):
                imm26 = insn & 0x3FFFFFF
                if imm26 & 0x2000000: imm26 -= 0x4000000
                op_b = "bl" if (insn >> 31) else "b"
                mnem = f"{op_b} 0x{addr + imm26 * 4:x}"
            elif (insn & 0xFF000010) == 0x54000000:
                imm19 = (insn >> 5) & 0x7FFFF
                if imm19 & 0x40000: imm19 -= 0x80000
                cc = _ARM_CONDS[insn & 0xF] or "al"
                mnem = f"b.{cc} 0x{addr + imm19 * 4:x}"
            elif (insn & 0x7F800000) == 0x52800000:  # MOVZ/MOVN/MOVK
                sf = bool(insn >> 31)
                opc = (insn >> 29) & 3
                hw = (insn >> 21) & 3
                imm16 = (insn >> 5) & 0xFFFF
                rd = _a64_reg(insn & 31, sf)
                mop = {0: "movn", 2: "movz", 3: "movk"}.get(opc, "mov")
                lsl = f", lsl #{hw * 16}" if hw else ""
                mnem = f"{mop} {rd}, #0x{imm16:x}{lsl}"
            elif (insn & 0x1F000000) == 0x11000000:  # ADD/SUB imm
                sf = bool(insn >> 31)
                sub = bool((insn >> 30) & 1)
                setflags = bool((insn >> 29) & 1)
                sh = (insn >> 22) & 1
                imm12 = (insn >> 10) & 0xFFF
                rn = _a64_reg((insn >> 5) & 31, sf, True)
                rd = _a64_reg(insn & 31, sf, not setflags)
                base_m = ("sub" if sub else "add") + ("s" if setflags else "")
                mnem = f"{base_m} {rd}, {rn}, #0x{imm12:x}" + (", lsl #12" if sh else "")
            elif (insn & 0x1F000000) == 0x10000000:  # ADR / ADRP
                immlo = (insn >> 29) & 3
                immhi = (insn >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20): imm -= (1 << 21)
                is_p = bool(insn >> 31)
                target = ((addr & ~0xFFF) + (imm << 12)) if is_p else (addr + imm)
                mnem = f"{'adrp' if is_p else 'adr'} {_a64_reg(insn & 31)}, 0x{target:x}"
            elif (insn & 0x3B000000) == 0x39000000:  # LDR/STR unsigned imm
                sz = (insn >> 30) & 3
                opc = (insn >> 22) & 3
                imm12 = (insn >> 10) & 0xFFF
                rn = _a64_reg((insn >> 5) & 31, True, True)
                rt = _a64_reg(insn & 31, sz == 3)
                scale = 1 << sz
                op_m = "str" if opc == 0 else "ldr"
                if sz == 0: op_m += "b"
                elif sz == 1: op_m += "h"
                off_s = f", #0x{imm12 * scale:x}" if imm12 else ""
                mnem = f"{op_m} {rt}, [{rn}{off_s}]"
        else:
            # ARM32
            cond = _ARM_CONDS[(insn >> 28) & 0xF]
            if insn == 0xE1A00000 or insn == 0xE320F000:
                mnem = "nop"
            elif (insn & 0x0FFFFFF0) == 0x012FFF10:
                mnem = f"bx{cond} {_arm_reg(insn & 0xF)}"
            elif (insn & 0x0F000000) == 0x0F000000:
                mnem = f"svc{cond} #0x{insn & 0xFFFFFF:x}"
            elif ((insn >> 25) & 7) == 0b101:
                imm24 = insn & 0xFFFFFF
                if imm24 & 0x800000: imm24 -= 0x1000000
                link = "l" if (insn >> 24) & 1 else ""
                mnem = f"b{link}{cond} 0x{addr + 8 + imm24 * 4:x}"
            elif ((insn >> 26) & 3) == 0:  # Data Processing
                i_bit = (insn >> 25) & 1
                opcode = (insn >> 21) & 0xF
                s_bit = (insn >> 20) & 1
                rn = (insn >> 16) & 0xF
                rd = (insn >> 12) & 0xF
                op_name = _ARM_DP_OPS[opcode]
                s_sfx = "s" if (s_bit and opcode not in (8, 9, 10, 11)) else ""
                if i_bit:
                    rot = ((insn >> 8) & 0xF) * 2
                    imm = _ror32(insn & 0xFF, rot)
                    op2 = f"#0x{imm:x}"
                else:
                    rm = insn & 0xF
                    op2 = _arm_reg(rm)
                if opcode in (13, 15):  # MOV / MVN
                    mnem = f"{op_name}{s_sfx}{cond} {_arm_reg(rd)}, {op2}"
                elif opcode in (8, 9, 10, 11):  # TST / TEQ / CMP / CMN
                    mnem = f"{op_name}{cond} {_arm_reg(rn)}, {op2}"
                else:
                    mnem = f"{op_name}{s_sfx}{cond} {_arm_reg(rd)}, {_arm_reg(rn)}, {op2}"
            elif ((insn >> 26) & 3) == 1:  # LDR / STR
                l_bit = (insn >> 20) & 1
                b_bit = (insn >> 22) & 1
                u_bit = (insn >> 23) & 1
                rn = (insn >> 16) & 0xF
                rt = (insn >> 12) & 0xF
                off = insn & 0xFFF
                op_m = ("ldr" if l_bit else "str") + ("b" if b_bit else "") + cond
                sign = "" if u_bit else "-"
                off_s = f", #{sign}0x{off:x}" if off else ""
                mnem = f"{op_m} {_arm_reg(rt)}, [{_arm_reg(rn)}{off_s}]"

        if mnem is None:
            mnem = f".word 0x{insn:08x}"

        parts = []
        if show_pos: parts.append(f"{addr:08x}:")
        if show_hex: parts.append(f"{raw_b.hex():<10}")
        parts.append(mnem)
        lines.append("  ".join(parts))

    return "\n".join(lines)


@register("Pseudo-Random Integer Generator")
def op_prng_int(data: str, args: list) -> str:
    a = normalize_args("Pseudo-Random Integer Generator", args)
    cnt = max(1, min(10000, _to_int(a[0], 1)))
    lo = _to_int(a[1], 0)
    hi = _to_int(a[2], 99)
    if hi < lo:
        lo, hi = hi, lo
    delim = resolve_delim(a[3], " ")
    out_fmt = str(a[4] or "Raw").lower()

    span = hi - lo + 1
    vals = [lo + secrets.randbelow(span) for _ in range(cnt)]
    if out_fmt == "hex":
        return delim.join(f"{v:x}" for v in vals)
    return delim.join(str(v) for v in vals)


@register("Generate De Bruijn Sequence")
def op_generate_debruijn(data: str, args: list) -> str:
    a = normalize_args("Generate De Bruijn Sequence", args)
    k = max(1, min(62, _to_int(a[0], 2)))
    n = max(1, min(16, _to_int(a[1], 3)))
    if k ** n > 200000:
        raise ValueError(f"De Bruijn sequence k^n = {k}^{n} exceeds safety limit (200,000).")

    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[:k]
    arr = [0] * (k * n)
    seq = []

    def db(t, p):
        if t > n:
            if n % p == 0:
                seq.extend(arr[1:p + 1])
        else:
            arr[t] = arr[t - p]
            db(t + 1, p)
            for j in range(arr[t - p] + 1, k):
                arr[t] = j
                db(t + 1, t)

    db(1, 1)
    return "".join(alphabet[i] for i in seq)


@register("Generate UUID")
def op_generate_uuid(data: str, args: list) -> str:
    a = normalize_args("Generate UUID", args)
    ver = str(a[0] or "v4").lower()
    ns_str = str(a[1] or "1b671a64-40d5-491e-99b0-da01ff1f3341").strip()
    name_str = str(data or "")

    if ver == "v1":
        return str(uuid.uuid1())
    if ver in ("v3", "v5"):
        try:
            ns = uuid.UUID(ns_str)
        except Exception:
            ns = uuid.NAMESPACE_DNS
        return str(uuid.uuid3(ns, name_str) if ver == "v3" else uuid.uuid5(ns, name_str))
    if ver == "v6":
        # RFC 9562 UUIDv6: 60-bit Gregorian timestamp reordered MSB-first
        u1 = uuid.uuid1()
        ts = u1.time  # 60-bit 100ns intervals since 1582-10-15
        time_high = (ts >> 28) & 0xFFFFFFFF
        time_mid = (ts >> 12) & 0xFFFF
        time_low_ver = (0x6 << 12) | (ts & 0xFFF)
        clk_seq = (0x8000 | (u1.clock_seq & 0x3FFF))
        return str(uuid.UUID(fields=(time_high, time_mid, time_low_ver, clk_seq >> 8, clk_seq & 0xFF, u1.node)))
    if ver == "v7":
        # RFC 9562 UUIDv7: 48-bit Unix ms timestamp + random
        ms = int(time.time() * 1000) & 0xFFFFFFFFFFFF
        rand_a = secrets.randbits(12)
        rand_b = secrets.randbits(62)
        hi = (ms << 16) | (0x7 << 12) | rand_a
        lo = (0x2 << 62) | rand_b
        val = (hi << 64) | lo
        return str(uuid.UUID(int=val))
    return str(uuid.uuid4())


@register("Analyse UUID")
def op_analyse_uuid(data: str, args: list) -> str:
    a = normalize_args("Analyse UUID", args)
    inc_meta = _to_bool(a[0], True)
    s = str(data).strip()
    u = uuid.UUID(s)

    ver = u.version
    # Determine variant directly from clock_seq_hi_variant byte
    var_byte = u.bytes[8]
    if (var_byte & 0x80) == 0:
        variant = "NCS backward compatibility"
    elif (var_byte & 0xC0) == 0x80:
        variant = "RFC 4122 / RFC 9562"
    elif (var_byte & 0xE0) == 0xC0:
        variant = "Microsoft Corporation backward compatibility"
    else:
        variant = "Reserved for future definition"

    lines = [
        f"UUID:     {u}",
        f"Version:  {ver if ver is not None else 'Unknown'}",
        f"Variant:  {variant}",
    ]
    if inc_meta:
        lines.append(f"Hex:      {u.hex}")
        lines.append(f"Integer:  {u.int}")
        if ver == 1:
            greg_epoch = datetime.datetime(1582, 10, 15, tzinfo=datetime.timezone.utc)
            dt = greg_epoch + datetime.timedelta(microseconds=u.time // 10)
            mac = ":".join(f"{(u.node >> (8 * i)) & 0xFF:02x}" for i in range(5, -1, -1))
            lines.append(f"Timestamp (UTC): {dt.isoformat()}")
            lines.append(f"Clock seq:       {u.clock_seq}")
            lines.append(f"Node (MAC):      {mac}")
        elif ver == 6:
            hi, mid, lo_ver = u.fields[0], u.fields[1], u.fields[2]
            ts = (hi << 28) | (mid << 12) | (lo_ver & 0xFFF)
            greg_epoch = datetime.datetime(1582, 10, 15, tzinfo=datetime.timezone.utc)
            dt = greg_epoch + datetime.timedelta(microseconds=ts // 10)
            mac = ":".join(f"{(u.node >> (8 * i)) & 0xFF:02x}" for i in range(5, -1, -1))
            lines.append(f"Timestamp (UTC): {dt.isoformat()}")
            lines.append(f"Node (MAC):      {mac}")
        elif ver == 7:
            ms = u.int >> 80
            dt = datetime.datetime.fromtimestamp(ms / 1000.0, tz=datetime.timezone.utc)
            lines.append(f"Timestamp (UTC): {dt.isoformat()} ({ms} ms)")
        elif ver == 3:
            lines.append("Type:     Name-based (MD5)")
        elif ver == 4:
            lines.append("Type:     Random / Pseudo-random")
        elif ver == 5:
            lines.append("Type:     Name-based (SHA-1)")
    return "\n".join(lines)


def _decode_otp_secret(secret_str):
    s = re.sub(r"\s+", "", str(secret_str or "")).upper()
    if not s:
        return b""
    # Try Base32 first (standard OTP format)
    cleaned = s.rstrip("=")
    if re.fullmatch(r"[A-Z2-7]+", cleaned):
        pad = cleaned + "=" * ((8 - len(cleaned) % 8) % 8)
        try:
            return base64.b32decode(pad)
        except Exception:
            pass
    return _smart_bytes(secret_str)


def _hotp_code(secret_bytes, counter, digits=6):
    msg = struct.pack(">Q", int(counter) & 0xFFFFFFFFFFFFFFFF)
    digest = hmac.new(secret_bytes, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


@register("Generate HOTP")
def op_generate_hotp(data: str, args: list) -> str:
    a = normalize_args("Generate HOTP", args)
    name = str(a[0] or "Account")
    digits = _clamp(_to_int(a[1], 6), 1, 10)
    counter = _to_int(a[2], 0)
    sec_b = _decode_otp_secret(data)
    b32 = base64.b32encode(sec_b).decode("ascii").rstrip("=")
    code = _hotp_code(sec_b, counter, digits)
    uri = f"otpauth://hotp/{name}?secret={b32}&counter={counter}&digits={digits}"
    return f"URI: {uri}\n\nHOTP: {code}"


@register("Generate TOTP")
def op_generate_totp(data: str, args: list) -> str:
    a = normalize_args("Generate TOTP", args)
    name = str(a[0] or "Account")
    digits = _clamp(_to_int(a[1], 6), 1, 10)
    t0 = _to_int(a[2], 0)
    t1 = max(1, _to_int(a[3], 30))
    now = time.time()
    counter = int((now - t0) // t1)
    rem = int(t1 - ((now - t0) % t1))
    sec_b = _decode_otp_secret(data)
    b32 = base64.b32encode(sec_b).decode("ascii").rstrip("=")
    code = _hotp_code(sec_b, counter, digits)
    uri = f"otpauth://totp/{name}?secret={b32}&period={t1}&digits={digits}"
    return f"URI: {uri}\n\nTOTP: {code} (valid for {rem}s)"


# --- Pure-Python ISO/IEC 18004 QR Code Generator & Parser (Versions 1..10) ---

_QR_GF_EXP = [0] * 512
_QR_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _QR_GF_EXP[_i] = _x
    _QR_GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _QR_GF_EXP[_i] = _QR_GF_EXP[_i - 255]


def _qr_gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _QR_GF_EXP[_QR_GF_LOG[a] + _QR_GF_LOG[b]]


def _qr_rs_gen(nsym):
    g = [1]
    for i in range(nsym):
        ng = [0] * (len(g) + 1)
        a = _QR_GF_EXP[i]
        for j, c in enumerate(g):
            ng[j] ^= c
            ng[j + 1] ^= _qr_gf_mul(c, a)
        g = ng
    return g


def _qr_rs_encode(data_cw, nsym):
    gen = _qr_rs_gen(nsym)
    res = list(data_cw) + [0] * nsym
    for i in range(len(data_cw)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _qr_gf_mul(gen[j], coef)
    return res[len(data_cw):]


# (ec_cw_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw) for versions 1..10
_QR_EC_TABLE = {
    1: {"L": (7, 1, 19, 0, 0), "M": (10, 1, 16, 0, 0), "Q": (13, 1, 13, 0, 0), "H": (17, 1, 9, 0, 0)},
    2: {"L": (10, 1, 34, 0, 0), "M": (16, 1, 28, 0, 0), "Q": (22, 1, 22, 0, 0), "H": (28, 1, 16, 0, 0)},
    3: {"L": (15, 1, 55, 0, 0), "M": (26, 1, 44, 0, 0), "Q": (18, 2, 17, 0, 0), "H": (22, 2, 13, 0, 0)},
    4: {"L": (20, 1, 80, 0, 0), "M": (18, 2, 32, 0, 0), "Q": (26, 2, 24, 0, 0), "H": (16, 4, 9, 0, 0)},
    5: {"L": (26, 1, 108, 0, 0), "M": (24, 2, 43, 0, 0), "Q": (18, 2, 15, 2, 16), "H": (22, 2, 11, 2, 12)},
    6: {"L": (18, 2, 68, 0, 0), "M": (16, 4, 27, 0, 0), "Q": (24, 4, 19, 0, 0), "H": (28, 4, 15, 0, 0)},
    7: {"L": (20, 2, 78, 0, 0), "M": (18, 4, 31, 0, 0), "Q": (18, 2, 14, 4, 15), "H": (26, 4, 13, 1, 14)},
    8: {"L": (24, 2, 97, 0, 0), "M": (22, 2, 38, 2, 39), "Q": (22, 4, 18, 2, 19), "H": (26, 4, 14, 2, 15)},
    9: {"L": (30, 2, 116, 0, 0), "M": (22, 3, 36, 2, 37), "Q": (20, 4, 16, 4, 17), "H": (24, 4, 12, 4, 13)},
    10: {"L": (18, 2, 68, 2, 69), "M": (26, 4, 43, 1, 44), "Q": (24, 6, 19, 2, 20), "H": (28, 6, 15, 2, 16)},
}
_QR_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}
_QR_REM_BITS = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}
_QR_EC_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}
_QR_MASK_FNS = [
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
    lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
]


def _qr_bch_format(ec_bits, mask_id):
    data = (ec_bits << 3) | mask_id
    d = data << 10
    gen = 0x537
    for i in range(14, 9, -1):
        if (d >> i) & 1:
            d ^= gen << (i - 10)
    return ((data << 10) | d) ^ 0x5412


def _qr_bch_version(ver):
    d = ver << 12
    gen = 0x1F25
    for i in range(17, 11, -1):
        if (d >> i) & 1:
            d ^= gen << (i - 12)
    return (ver << 12) | d


def _qr_build_template(ver):
    size = 4 * ver + 17
    mod = [[0] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_f(r, c, v):
        if 0 <= r < size and 0 <= c < size:
            mod[r][c] = v
            func[r][c] = True

    def draw_finder(r0, c0):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < size and 0 <= c < size:
                    if 0 <= dr <= 6 and 0 <= dc <= 6:
                        on = (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4))
                        set_f(r, c, 1 if on else 0)
                    else:
                        set_f(r, c, 0)

    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    # Alignment patterns
    centers = _QR_ALIGN[ver]
    for cr in centers:
        for cc in centers:
            if func[cr][cc]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    on = (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0))
                    set_f(cr + dr, cc + dc, 1 if on else 0)

    # Timing patterns
    for i in range(8, size - 8):
        if not func[6][i]:
            set_f(6, i, 1 if i % 2 == 0 else 0)
        if not func[i][6]:
            set_f(i, 6, 1 if i % 2 == 0 else 0)

    # Dark module & format reserve
    set_f(size - 8, 8, 1)
    for i in range(9):
        if i != 6:
            func[8][i] = True
            func[i][8] = True
    for i in range(8):
        func[8][size - 1 - i] = True
        func[size - 1 - i][8] = True

    if ver >= 7:
        vbits = _qr_bch_version(ver)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_f(r, c, bit)
            set_f(c, r, bit)

    return mod, func, size


def _qr_apply_format(mod, size, ec_bits, mask_id):
    fmt = _qr_bch_format(ec_bits, mask_id)
    coords1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    coords2 = [(size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8), (size - 5, 8), (size - 6, 8), (size - 7, 8),
               (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5), (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1)]
    for i in range(15):
        bit = (fmt >> (14 - i)) & 1
        r1, c1 = coords1[i]
        r2, c2 = coords2[i]
        mod[r1][c1] = bit
        mod[r2][c2] = bit


def _qr_zigzag_coords(func, size):
    coords = []
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not func[r][c]:
                    coords.append((r, c))
        col -= 2
        up = not up
    return coords


def _qr_penalty(mod, size):
    pen = 0
    # Rule 1
    for r in range(size):
        run = 1
        for c in range(1, size):
            if mod[r][c] == mod[r][c - 1]:
                run += 1
                if run == 5: pen += 3
                elif run > 5: pen += 1
            else:
                run = 1
    for c in range(size):
        run = 1
        for r in range(1, size):
            if mod[r][c] == mod[r - 1][c]:
                run += 1
                if run == 5: pen += 3
                elif run > 5: pen += 1
            else:
                run = 1
    # Rule 2
    for r in range(size - 1):
        for c in range(size - 1):
            v = mod[r][c]
            if v == mod[r][c + 1] == mod[r + 1][c] == mod[r + 1][c + 1]:
                pen += 3
    # Rule 4
    dark = sum(sum(row) for row in mod)
    pct = dark * 100.0 / float(size * size)
    pen += min(abs(int(pct // 5) * 5 - 50) // 5, abs((int(pct // 5) + 1) * 5 - 50) // 5) * 10
    return pen


def _qr_encode_matrix(payload_bytes, ec_letter="M"):
    # Choose smallest version 1..10 that fits byte mode
    ver = None
    for v in range(1, 11):
        ec_cw, b1, d1, b2, d2 = _QR_EC_TABLE[v][ec_letter]
        total_data_cw = b1 * d1 + b2 * d2
        cc_bits = 8 if v <= 9 else 16
        cap_bytes = (total_data_cw * 8 - 4 - cc_bits) // 8
        if len(payload_bytes) <= cap_bytes:
            ver = v
            break
    if ver is None:
        raise ValueError("Payload too large for QR code Versions 1-10.")

    ec_cw, b1, d1, b2, d2 = _QR_EC_TABLE[ver][ec_letter]
    total_data_cw = b1 * d1 + b2 * d2
    bits = []
    def push_bits(val, nbits):
        for i in range(nbits - 1, -1, -1):
            bits.append((val >> i) & 1)

    push_bits(0b0100, 4)  # Byte mode
    push_bits(len(payload_bytes), 8 if ver <= 9 else 16)
    for byte in payload_bytes:
        push_bits(byte, 8)
    # Terminator & padding
    for _ in range(min(4, total_data_cw * 8 - len(bits))):
        bits.append(0)
    while len(bits) % 8 != 0:
        bits.append(0)
    data_cw = [sum(bits[i + j] << (7 - j) for j in range(8)) for i in range(0, len(bits), 8)]
    pad_cycle = [0xEC, 0x11]
    pi = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_cycle[pi & 1])
        pi += 1

    # Split into RS blocks
    blocks = []
    ecs = []
    idx = 0
    for _ in range(b1):
        blk = data_cw[idx:idx + d1]
        blocks.append(blk)
        ecs.append(_qr_rs_encode(blk, ec_cw))
        idx += d1
    for _ in range(b2):
        blk = data_cw[idx:idx + d2]
        blocks.append(blk)
        ecs.append(_qr_rs_encode(blk, ec_cw))
        idx += d2

    final_cw = []
    max_d = max(len(b) for b in blocks)
    for i in range(max_d):
        for b in blocks:
            if i < len(b): final_cw.append(b[i])
    for i in range(ec_cw):
        for e in ecs:
            if i < len(e): final_cw.append(e[i])

    final_bits = []
    for cw in final_cw:
        for i in range(7, -1, -1):
            final_bits.append((cw >> i) & 1)
    final_bits.extend([0] * _QR_REM_BITS[ver])

    base_mod, func, size = _qr_build_template(ver)
    zcoords = _qr_zigzag_coords(func, size)
    ec_bits = _QR_EC_BITS[ec_letter]

    best_mod = None
    best_pen = 10 ** 9
    for mask_id, mfn in enumerate(_QR_MASK_FNS):
        cand = [row[:] for row in base_mod]
        for bi, (r, c) in enumerate(zcoords):
            bit = final_bits[bi] if bi < len(final_bits) else 0
            cand[r][c] = bit ^ (1 if mfn(r, c) else 0)
        _qr_apply_format(cand, size, ec_bits, mask_id)
        p = _qr_penalty(cand, size)
        if p < best_pen:
            best_pen = p
            best_mod = cand

    return best_mod, size


@register("Generate QR Code")
def op_generate_qr_code(data: str, args: list) -> str:
    a = normalize_args("Generate QR Code", args)
    fmt = str(a[0] or "PNG").upper()
    mod_px = max(1, min(32, _to_int(a[1], 5)))
    margin = max(0, min(16, _to_int(a[2], 4)))
    ec_map = {"LOW": "L", "MEDIUM": "M", "QUARTILE": "Q", "HIGH": "H"}
    ec_letter = ec_map.get(str(a[3] or "Medium").upper(), "M")

    b = _smart_bytes(data)
    matrix, n = _qr_encode_matrix(b, ec_letter)
    full = n + 2 * margin
    px_size = full * mod_px

    if fmt == "SVG":
        rects = []
        for r in range(n):
            for c in range(n):
                if matrix[r][c]:
                    rects.append(f'<rect x="{(c + margin) * mod_px}" y="{(r + margin) * mod_px}" width="{mod_px}" height="{mod_px}"/>')
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{px_size}" height="{px_size}" viewBox="0 0 {px_size} {px_size}">'
            f'<rect width="100%" height="100%" fill="#ffffff"/>'
            f'<g fill="#000000">{"".join(rects)}</g></svg>'
        )

    if fmt == "EPS":
        lines = [
            "%!PS-Adobe-3.0 EPSF-3.0",
            f"%%BoundingBox: 0 0 {px_size} {px_size}",
            "1 setgray 0 0 " + f"{px_size} {px_size} rectfill",
            "0 setgray",
        ]
        for r in range(n):
            for c in range(n):
                if matrix[r][c]:
                    x = (c + margin) * mod_px
                    y = px_size - ((r + margin + 1) * mod_px)
                    lines.append(f"{x} {y} {mod_px} {mod_px} rectfill")
        lines.append("showpage")
        return "\n".join(lines)

    if fmt == "PDF":
        ops = ["1 1 1 rg", f"0 0 {px_size} {px_size} re f", "0 0 0 rg"]
        for r in range(n):
            for c in range(n):
                if matrix[r][c]:
                    x = (c + margin) * mod_px
                    y = px_size - ((r + margin + 1) * mod_px)
                    ops.append(f"{x} {y} {mod_px} {mod_px} re f")
        stream = "\n".join(ops).encode("ascii")
        objs = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            f"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 {px_size} {px_size}] /Contents 4 0 R >> endobj\n".encode("ascii"),
            f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
        ]
        pdf = bytearray(b"%PDF-1.4\n")
        offs = []
        for o in objs:
            offs.append(len(pdf))
            pdf.extend(o)
        xref_off = len(pdf)
        pdf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
        for off in offs:
            pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        pdf.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF".encode("ascii"))
        return bytes_to_str(bytes(pdf))

    # Default PNG
    rgba = bytearray([255] * (px_size * px_size * 4))
    for r in range(n):
        for c in range(n):
            if matrix[r][c]:
                for dy in range(mod_px):
                    yy = (r + margin) * mod_px + dy
                    for dx in range(mod_px):
                        xx = (c + margin) * mod_px + dx
                        di = (yy * px_size + xx) * 4
                        rgba[di] = 0; rgba[di + 1] = 0; rgba[di + 2] = 0; rgba[di + 3] = 255
    return png_to_data_uri(px_size, px_size, bytes(rgba))


@register("Parse QR Code")
def op_parse_qr_code(data: str, args: list) -> str:
    a = normalize_args("Parse QR Code", args)
    normalise = _to_bool(a[0], False)
    w, h, rgba = png_decode_rgba(_bin_bytes(data))

    lums = [0.299 * rgba[i] + 0.587 * rgba[i + 1] + 0.114 * rgba[i + 2] for i in range(0, len(rgba), 4)]
    min_l, max_l = min(lums), max(lums)
    thresh = (min_l + max_l) / 2.0 if normalise or max_l > min_l else 128.0
    dark = [1 if l < thresh else 0 for l in lums]

    # Find bounding box of dark pixels
    min_x, max_x, min_y, max_y = w, -1, h, -1
    for y in range(h):
        for x in range(w):
            if dark[y * w + x]:
                if x < min_x: min_x = x
                if x > max_x: max_x = x
                if y < min_y: min_y = y
                if y > max_y: max_y = y
    if max_x <= min_x or max_y <= min_y:
        raise ValueError("No QR code dark modules detected.")

    qr_w = max_x - min_x + 1
    qr_h = max_y - min_y + 1
    # Measure top-left finder pattern outer 7-module bar width along min_y
    run_x = 0
    while min_x + run_x <= max_x and dark[min_y * w + min_x + run_x]:
        run_x += 1
    if run_x < 7:
        raise ValueError("Could not detect QR finder pattern.")
    mod_px = run_x / 7.0
    est_n = int(round(max(qr_w, qr_h) / mod_px))
    ver = max(1, min(10, int(round((est_n - 17) / 4.0))))
    n = 4 * ver + 17
    step_x = qr_w / float(n)
    step_y = qr_h / float(n)

    mat = [[0] * n for _ in range(n)]
    for r in range(n):
        sy = min(h - 1, int(min_y + (r + 0.5) * step_y))
        for c in range(n):
            sx = min(w - 1, int(min_x + (c + 0.5) * step_x))
            mat[r][c] = dark[sy * w + sx]

    # Read 15-bit format string around top-left finder
    coords1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    fmt_raw = 0
    for r, c in coords1:
        fmt_raw = (fmt_raw << 1) | mat[r][c]

    best_fmt = None
    best_dist = 99
    for ec_letter, ec_bits in _QR_EC_BITS.items():
        for mask_id in range(8):
            cand_fmt = _qr_bch_format(ec_bits, mask_id)
            dist = bin(fmt_raw ^ cand_fmt).count("1")
            if dist < best_dist:
                best_dist = dist
                best_fmt = (ec_letter, mask_id)
    ec_letter, mask_id = best_fmt
    mfn = _QR_MASK_FNS[mask_id]

    _, func, _ = _qr_build_template(ver)
    zcoords = _qr_zigzag_coords(func, n)
    raw_bits = [mat[r][c] ^ (1 if mfn(r, c) else 0) for r, c in zcoords]

    ec_cw, b1, d1, b2, d2 = _QR_EC_TABLE[ver][ec_letter]
    total_data_cw = b1 * d1 + b2 * d2
    total_cw = total_data_cw + (b1 + b2) * ec_cw
    cws = [sum(raw_bits[i * 8 + j] << (7 - j) for j in range(8)) for i in range(min(total_cw, len(raw_bits) // 8))]

    # De-interleave data codewords
    blocks = [[] for _ in range(b1 + b2)]
    max_d = max(d1, d2)
    idx = 0
    for col in range(max_d):
        for bi in range(b1 + b2):
            blen = d1 if bi < b1 else d2
            if col < blen and idx < len(cws):
                blocks[bi].append(cws[idx])
                idx += 1
    data_cw = [byte for blk in blocks for byte in blk]
    dbits = []
    for byte in data_cw:
        for i in range(7, -1, -1):
            dbits.append((byte >> i) & 1)

    # Decode segments (Byte / Alphanumeric / Numeric)
    bpos = [0]
    def read_bits(nb):
        v = 0
        for _ in range(nb):
            if bpos[0] >= len(dbits):
                return 0
            v = (v << 1) | dbits[bpos[0]]
            bpos[0] += 1
        return v

    out_bytes = bytearray()
    alnum_chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    while bpos[0] + 4 <= len(dbits):
        mode = read_bits(4)
        if mode == 0:
            break
        if mode == 0b0100:  # Byte
            cnt = read_bits(8 if ver <= 9 else 16)
            for _ in range(cnt):
                out_bytes.append(read_bits(8))
        elif mode == 0b0010:  # Alphanumeric
            cnt = read_bits(9 if ver <= 9 else 11)
            while cnt >= 2:
                val = read_bits(11)
                out_bytes.extend((alnum_chars[val // 45] + alnum_chars[val % 45]).encode("ascii"))
                cnt -= 2
            if cnt == 1:
                out_bytes.extend(alnum_chars[read_bits(6)].encode("ascii"))
        elif mode == 0b0001:  # Numeric
            cnt = read_bits(10 if ver <= 9 else 12)
            while cnt >= 3:
                out_bytes.extend(f"{read_bits(10):03d}".encode("ascii"))
                cnt -= 3
            if cnt == 2:
                out_bytes.extend(f"{read_bits(7):02d}".encode("ascii"))
            elif cnt == 1:
                out_bytes.extend(f"{read_bits(4):01d}".encode("ascii"))
        else:
            break

    return bytes_to_str(bytes(out_bytes))


@register("Haversine distance")
def op_haversine_distance(data: str, args: list) -> str:
    nums = [float(x) for x in re.findall(r"[-+]?\d+(?:\.\d+)?", str(data))]
    if len(nums) < 4:
        raise ValueError("Haversine distance requires 4 coordinates: lat1, lon1, lat2, lon2.")
    lat1, lon1, lat2, lon2 = map(math.radians, nums[:4])
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = math.sin(dlat / 2.0) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2.0) ** 2
    c = 2.0 * math.asin(min(1.0, math.sqrt(a)))
    km = 6371.0 * c
    miles = km * 0.621371192
    return f"{km:.6f} km ({miles:.6f} miles)"


@register("HTML To Text")
def op_html_to_text(data: str, args: list) -> str:
    p = _HTMLTextParser(rich_blocks=True)
    p.feed(str(data))
    p.close()
    raw = "".join(p.parts)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


_LOREM_WORDS = (
    "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore et dolore magna aliqua "
    "ut enim ad minim veniam quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat "
    "duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur "
    "excepteur sint occaecat cupidatat non proident sunt in culpa qui officia deserunt mollit anim id est laborum "
    "curabitur pretium tincidunt lacus nulla gravida orci a odio nullam varius turpis et commodo pharetra "
    "est eros bibendum elit nec luctus magna felis sollicitudin mauris integer in mauris eu nibh euismod gravida"
).split()


@register("Generate Lorem Ipsum")
def op_generate_lorem_ipsum(data: str, args: list) -> str:
    a = normalize_args("Generate Lorem Ipsum", args)
    length = max(1, min(10000, _to_int(a[0], 3)))
    unit = str(a[1] or "Paragraphs").lower()

    def make_sentence(offset, wcount=12):
        ws = [_LOREM_WORDS[(offset + i) % len(_LOREM_WORDS)] for i in range(wcount)]
        ws[0] = ws[0].capitalize()
        return " ".join(ws) + "."

    if "word" in unit:
        return " ".join(_LOREM_WORDS[i % len(_LOREM_WORDS)] for i in range(length))
    if "sentence" in unit:
        return " ".join(make_sentence(i * 7, 10 + (i % 5)) for i in range(length))
    if "byte" in unit:
        buf = []
        i = 0
        while sum(len(x) + 1 for x in buf) < length:
            buf.append(make_sentence(i * 7, 11))
            i += 1
        return " ".join(buf)[:length]
    # Paragraphs
    paras = []
    for p in range(length):
        sents = [make_sentence(p * 23 + s * 7, 10 + ((p + s) % 5)) for s in range(4)]
        paras.append(" ".join(sents))
    return "\n\n".join(paras)


@register("Numberwang")
def op_numberwang(data: str, args: list) -> str:
    s = str(data).strip()
    if not s:
        return "That's Numberwang!"
    val = sum(ord(c) for c in s)
    if val % 2 == 0 or re.fullmatch(r"[-+]?\d+(?:\.\d+)?", s):
        return f"{s} — That's Numberwang!"
    return f"{s} — Rotate the board! Let's play Wangernumb!"


@register("XKCD Random Number")
def op_xkcd_random(data: str, args: list) -> str:
    return "4"


@register("Automated Validation Test Op")
def op_automated_validation_test(data: str, args: list) -> str:
    a = normalize_args("Automated Validation Test Op", args)
    return json.dumps({"input": str(data), "args": a}, ensure_ascii=False)


# ===========================================================================
# 4. FLOW CONTROL (10 operations + bake_recipe)
# ===========================================================================

_UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LO = _UP.lower()
_CAESAR_TRANS = {
    sh: str.maketrans(_UP + _LO, _UP[sh:] + _UP[:sh] + _LO[sh:] + _LO[:sh])
    for sh in range(1, 26)
}


def _magic_score(b):
    """Score byte buffer for human readability (higher = more likely decoded plaintext)."""
    if not b:
        return -1e9
    n = len(b)
    printable = sum(1 for x in b if 32 <= x <= 126 or x in (9, 10, 13))
    ratio = printable / float(n)
    if ratio < 0.70:
        return ratio * 20.0 - 50.0
    txt = b.decode("latin-1")
    alpha = sum(1 for c in txt if c.isalpha())
    spaces = txt.count(" ") + txt.count("\n")
    nl, acounts = _alpha_hist(b)
    eng_bonus = 0.0
    if nl >= 4:
        chi = sum(((acounts.get(ch, 0) - nl * p) ** 2) / (nl * p) for ch, p in _ENG_FREQ.items())
        eng_bonus = max(0.0, 40.0 - min(40.0, chi * 0.4))
    ent = -sum((c / float(n)) * math.log2(c / float(n)) for c in _byte_hist(b) if c)
    ent_bonus = max(0.0, (6.0 - ent) * 5.0)
    return ratio * 50.0 + (alpha / float(n)) * 20.0 + (spaces / float(n)) * 15.0 + eng_bonus + ent_bonus


def _magic_candidates(cur_str, intensive=False):
    """Generate (op_label, decoded_str) candidate steps for Magic."""
    cands = []
    s = cur_str.strip()
    if not s:
        return cands

    # 1. Base64
    b64_clean = re.sub(r"\s+", "", s)
    if len(b64_clean) >= 4 and re.fullmatch(r"[A-Za-z0-9+/_=-]+", b64_clean):
        try:
            pad = b64_clean + "=" * ((4 - len(b64_clean) % 4) % 4)
            raw = base64.urlsafe_b64decode(pad) if ("-" in pad or "_" in pad) else base64.b64decode(pad, validate=False)
            if raw and bytes_to_str(raw) != cur_str:
                cands.append(("From Base64", bytes_to_str(raw)))
        except Exception:
            pass

    # 2. Hex
    hex_clean = re.sub(r"0x|\\x|\s+", "", s)
    if len(hex_clean) >= 4 and len(hex_clean) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_clean):
        try:
            raw = bytes.fromhex(hex_clean)
            if raw and bytes_to_str(raw) != cur_str:
                cands.append(("From Hex", bytes_to_str(raw)))
        except Exception:
            pass

    # 3. URL Decode
    if "%" in s and re.search(r"%[0-9a-fA-F]{2}", s) and "URL Decode" in REGISTRY:
        try:
            res = REGISTRY["URL Decode"](cur_str, normalize_args("URL Decode", None))
            if res != cur_str:
                cands.append(("URL Decode", res))
        except Exception:
            pass

    # 4. HTML Entity
    if "&" in s and ";" in s:
        res = html.unescape(cur_str)
        if res != cur_str:
            cands.append(("From HTML Entity", res))

    # 5. Binary / Decimal / Octal
    if re.fullmatch(r"[01\s]+", s) and len(re.sub(r"\s+", "", s)) >= 8:
        bits = re.sub(r"\s+", "", s)
        if len(bits) % 8 == 0:
            raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
            cands.append(("From Binary", bytes_to_str(raw)))
    if re.fullmatch(r"(?:\d{1,3}[\s,]+)+\d{1,3}", s):
        nums = [int(x) for x in re.findall(r"\d+", s)]
        if nums and all(0 <= x <= 255 for x in nums):
            cands.append(("From Decimal", bytes_to_str(bytes(nums))))

    # 6. Gzip / Zlib
    raw_b = _bin_bytes(cur_str)
    if raw_b.startswith(b"\x1f\x8b"):
        try:
            cands.append(("Gunzip", bytes_to_str(zlib.decompress(raw_b, 16 + zlib.MAX_WBITS))))
        except Exception:
            pass
    elif raw_b.startswith((b"\x78\x9c", b"\x78\xda", b"\x78\x01")):
        try:
            cands.append(("Zlib Inflate", bytes_to_str(zlib.decompress(raw_b))))
        except Exception:
            pass

    # 7. JWT
    if s.startswith("eyJ") and s.count(".") == 2 and "JWT Decode" in REGISTRY:
        try:
            cands.append(("JWT Decode", REGISTRY["JWT Decode"](s, normalize_args("JWT Decode", None))))
        except Exception:
            pass

    # 8. UNIX Timestamp
    if re.fullmatch(r"1\d{9}(?:\d{3})?", s):
        try:
            ts = int(s) / (1000.0 if len(s) == 13 else 1.0)
            cands.append(("From UNIX Timestamp", datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat()))
        except Exception:
            pass

    # 9. ROT13 & Caesar / XOR (when intensive or text-like)
    if any("A" <= c.upper() <= "Z" for c in s[:128]):
        cands.append(("ROT13", cur_str.translate(_CAESAR_TRANS[13])))
        if intensive:
            for sh in range(1, 26):
                if sh != 13:
                    cands.append((f"ROT{sh}", cur_str.translate(_CAESAR_TRANS[sh])))

    if intensive and raw_b:
        for k in range(1, 256):
            xb = bytes(byte ^ k for byte in raw_b)
            if sum(1 for x in xb if 32 <= x <= 126 or x in (9, 10, 13)) / float(len(xb)) > 0.85:
                cands.append((f"XOR (0x{k:02x})", bytes_to_str(xb)))

    return cands


@register("Magic")
def op_magic(data: str, args: list) -> str:
    a = normalize_args("Magic", args)
    depth = max(1, min(6, _to_int(a[0], 3)))
    intensive = _to_bool(a[1], False)
    crib = str(a[3] or "").strip()
    crib_re = re.compile(crib) if crib else None

    if not str(data).strip():
        return "No input data for Magic."

    # Beam search across depth
    beam = [([], str(data))]
    seen = {str(data)}
    results = []

    for _ in range(depth):
        next_beam = []
        for path, cur in beam:
            for op_name, nxt in _magic_candidates(cur, intensive=intensive):
                if nxt in seen:
                    continue
                seen.add(nxt)
                new_path = path + [op_name]
                sc = _magic_score(_smart_bytes(nxt))
                if crib_re and crib_re.search(nxt):
                    sc += 200.0
                results.append((sc, new_path, nxt))
                next_beam.append((sc, new_path, nxt))
        next_beam.sort(key=lambda x: x[0], reverse=True)
        beam = [(p, d) for _, p, d in next_beam[:8]]
        if not beam:
            break

    if not results:
        return "Magic found no likely decoding transformations."

    results.sort(key=lambda x: x[0], reverse=True)
    lines = []
    for sc, path, out in results[:5]:
        recipe_s = " -> ".join(path)
        preview = out if len(out) <= 500 else out[:500] + "..."
        lines.append(f"Recipe: {recipe_s} (score: {sc:.1f})\nOutput: {preview}")
    return "\n\n".join(lines)


@register("Comment", "Label", "Merge", "Return", "Jump", "Conditional Jump", "Register")
def op_flow_noop(data: str, args: list) -> str:
    return "" if data is None else str(data)


@register("Fork")
def op_fork(data: str, args: list) -> str:
    a = normalize_args("Fork", args)
    split_d = unescape_c(str(a[0] if a[0] is not None else "\n"))
    merge_d = unescape_c(str(a[1] if a[1] is not None else "\n"))
    parts = str(data).split(split_d) if split_d else list(str(data))
    return merge_d.join(parts)


@register("Subsection")
def op_subsection(data: str, args: list) -> str:
    a = normalize_args("Subsection", args)
    pat_s = str(a[0] or "")
    if not pat_s:
        return "" if data is None else str(data)
    flags = 0 if _to_bool(a[1], True) else re.IGNORECASE
    m = re.findall(pat_s, str(data), flags) if _to_bool(a[2], True) else ([re.search(pat_s, str(data), flags).group(0)] if re.search(pat_s, str(data), flags) else [])
    return "\n".join(x if isinstance(x, str) else x[0] for x in m)


# --- Multi-step Recipe Execution Engine with Full Flow Control ---

def _substitute_registers(args, regs):
    if not regs or not args:
        return args
    def _sub_str(s):
        return re.sub(r"\$R(\d+)", lambda m: regs.get(int(m.group(1)), m.group(0)), s)
    out = []
    for v in args:
        if isinstance(v, str):
            out.append(_sub_str(v))
        elif isinstance(v, dict):
            nv = dict(v)
            if isinstance(nv.get("string"), str):
                nv["string"] = _sub_str(nv["string"])
            out.append(nv)
        else:
            out.append(v)
    return out


def _find_matching_merge(steps, start_idx):
    depth = 1
    for i in range(start_idx + 1, len(steps)):
        st = steps[i]
        op = st["op"] if isinstance(st, dict) else str(st)
        if op in ("Fork", "Subsection"):
            depth += 1
        elif op == "Merge":
            norm = normalize_args("Merge", st.get("args") if isinstance(st, dict) else None)
            merge_all = _to_bool(norm[0], True)
            if merge_all:
                return i
            depth -= 1
            if depth == 0:
                return i
    return len(steps)


def _jump_pc(pc, lbl, max_j, labels, jump_counts):
    if lbl in labels:
        target = labels[lbl]
        if target > pc:
            return target
        cnt = jump_counts.get(pc, 0)
        if cnt < max_j:
            jump_counts[pc] = cnt + 1
            return target
    return pc + 1


def _exec_steps(data, steps, regs):
    cur = "" if data is None else str(data)
    labels = {}
    for idx, st in enumerate(steps):
        op_name = st["op"] if isinstance(st, dict) else str(st)
        if op_name == "Label":
            norm = normalize_args("Label", st.get("args") if isinstance(st, dict) else None)
            lbl = str(norm[0] or "").strip()
            if lbl:
                labels[lbl] = idx

    jump_counts = {}
    pc = 0
    total_steps = 0
    while pc < len(steps):
        total_steps += 1
        if total_steps > 10000:
            raise RuntimeError("Recipe execution exceeded maximum 10,000 steps (infinite loop guard).")

        st = steps[pc]
        op_name = st["op"] if isinstance(st, dict) else str(st)
        raw_args = st.get("args") if isinstance(st, dict) else None
        norm = normalize_args(op_name, raw_args)
        norm = _substitute_registers(norm, regs)

        if op_name in ("Comment", "Label", "Merge"):
            pc += 1
            continue

        if op_name == "Return":
            return cur, True

        if op_name == "Register":
            pat_s = str(norm[0] or "([\\s\\S]*)")
            flags = 0
            if _to_bool(norm[1], True): flags |= re.IGNORECASE
            if _to_bool(norm[2], False): flags |= re.MULTILINE
            if _to_bool(norm[3], False): flags |= re.DOTALL
            m = re.search(pat_s, cur, flags)
            if m:
                if m.lastindex:
                    for gi in range(1, m.lastindex + 1):
                        regs[gi - 1] = m.group(gi) if m.group(gi) is not None else ""
                else:
                    regs[0] = m.group(0)
            pc += 1
            continue

        if op_name == "Jump":
            lbl = str(norm[0] or "").strip()
            max_j = max(0, _to_int(norm[1], 10))
            pc = _jump_pc(pc, lbl, max_j, labels, jump_counts)
            continue

        if op_name == "Conditional Jump":
            pat_s = str(norm[0] or "")
            inv = _to_bool(norm[1], False)
            lbl = str(norm[2] or "").strip()
            max_j = max(0, _to_int(norm[3], 10))
            matched = bool(re.search(pat_s, cur)) if pat_s else False
            if inv:
                matched = not matched
            pc = _jump_pc(pc, lbl, max_j, labels, jump_counts) if matched else pc + 1
            continue

        if op_name == "Fork":
            split_d = unescape_c(str(norm[0] if norm[0] is not None else "\n"))
            merge_d = unescape_c(str(norm[1] if norm[1] is not None else "\n"))
            ignore_err = _to_bool(norm[2], False)
            end_idx = _find_matching_merge(steps, pc)
            sub_steps = steps[pc + 1:end_idx]
            branches = cur.split(split_d) if split_d else list(cur)
            out_branches = []
            for br in branches:
                try:
                    res, _ = _exec_steps(br, sub_steps, dict(regs))
                    out_branches.append(res)
                except Exception:
                    if ignore_err:
                        out_branches.append(br)
                    else:
                        raise
            cur = merge_d.join(out_branches)
            pc = end_idx + 1 if end_idx < len(steps) else end_idx
            continue

        if op_name == "Subsection":
            pat_s = str(norm[0] or "")
            flags = 0 if _to_bool(norm[1], True) else re.IGNORECASE
            is_global = _to_bool(norm[2], True)
            ignore_err = _to_bool(norm[3], False)
            end_idx = _find_matching_merge(steps, pc)
            sub_steps = steps[pc + 1:end_idx]
            if pat_s:
                def _repl(match):
                    seg = match.group(0)
                    try:
                        res, _ = _exec_steps(seg, sub_steps, dict(regs))
                        return res
                    except Exception:
                        if ignore_err:
                            return seg
                        raise
                cur = re.sub(pat_s, _repl, cur, count=0 if is_global else 1, flags=flags)
            pc = end_idx + 1 if end_idx < len(steps) else end_idx
            continue

        fn = REGISTRY.get(op_name)
        if fn is None:
            raise KeyError(f"Unknown CyberChef operation: {op_name}")
        res = fn(cur, norm)
        cur = bytes_to_str(res) if isinstance(res, (bytes, bytearray)) else ("" if res is None else str(res))
        pc += 1

    return cur, False


def bake_recipe(data: str, steps: list) -> str:
    """Execute a multi-step CyberChef recipe including Flow control ops."""
    from . import load_all_ops
    load_all_ops()
    norm_steps = []
    for st in (steps or []):
        if isinstance(st, dict):
            norm_steps.append({"op": st.get("op") or st.get("name"), "args": st.get("args")})
        elif isinstance(st, (list, tuple)) and len(st) >= 1:
            norm_steps.append({"op": str(st[0]), "args": st[1] if len(st) > 1 else None})
        else:
            norm_steps.append({"op": str(st), "args": None})
    result, _ = _exec_steps(data, norm_steps, {})
    return result
