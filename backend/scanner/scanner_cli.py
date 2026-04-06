#!/usr/bin/env python3
"""
VulnScanner - APK/IPA/Repository Scanner
- APK: JADX decompilation + raw DEX/manifest extraction
- IPA: plist, JS, config, and binary string extraction
- REPO: walks ALL source/config/resource files (same coverage as APK text scan)
         + extracts strings from any pre-built APK/DEX/AAR found in the repo
- Vulnerability matching done by Laravel via MySQL

FIX: AndroidManifest.xml inside APK is binary AXML format - NOT plain XML.
     Now decoded properly via androguard AXMLPrinter -> apktool -> raw strings
     (priority order). This fixes false positives / missed detections on
     manifest attributes like allowBackup, debuggable, usesCleartextTraffic.
"""

import sys, os, json, zipfile, hashlib, re, uuid, subprocess, shutil, tempfile
from datetime import datetime

JADX_PATH = os.path.expanduser("~/jadx/bin/jadx")

TEXT_EXTENSIONS = (
    ".smali", ".xml", ".json", ".properties", ".txt",
    ".html", ".js", ".ts", ".kt", ".java", ".yml",
    ".yaml", ".ini", ".cfg", ".gradle", ".plist",
    ".swift", ".m", ".h", ".strings", ".stringsdict",
    ".gradle.kts", ".toml",
)

SOURCE_EXTENSIONS = (
    ".java", ".kt", ".kts",
    ".swift", ".m", ".mm", ".h",
    ".xml", ".json", ".properties", ".yml", ".yaml", ".ini", ".cfg", ".toml",
    ".gradle", ".gradle.kts",
    ".plist", ".strings", ".stringsdict",
    ".js", ".ts", ".jsx", ".tsx",
    ".txt", ".html", ".md",
    ".smali",
    ".rb", ".py", ".sh", ".bash",
    ".pem", ".key", ".cer", ".crt", ".p12", ".jks", ".keystore",
    ".env", ".env.local", ".env.production", ".env.development",
    ".pro",
)

REPO_SKIP_DIRS = {
    ".git", ".github", ".idea", ".gradle", ".mvn",
    "node_modules", "vendor", "Pods", "Carthage",
    "__pycache__", ".pytest_cache",
    "DerivedData", "xcuserdata",
    "fastlane", "gradle/wrapper",
    ".dart_tool", ".pub-cache",
}

BUILD_NOISE_DIRS = {
    "intermediates", "tmp", "generated", "kotlin", "java_res",
    "res", "backed_up_manifest", "merged_res", "merged_java_res",
    "desugar_graph", "dex_archive",
}

ASSET_EXTENSIONS_TO_SKIP = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    ".mp3", ".mp4", ".wav", ".ogg", ".aac", ".flac", ".m4a",
    ".avi", ".mov", ".mkv", ".flv", ".webm",
    ".ttf", ".otf", ".woff", ".woff2",
    ".bin", ".dat", ".nib", ".car",
)

LARGE_APK_THRESHOLD        = 500 * 1024 * 1024
REPO_FILE_SIZE_LIMIT       = 10  * 1024 * 1024
BINARY_ARTIFACT_EXTENSIONS = (".apk", ".aar", ".dex", ".jar")
BINARY_ARTIFACT_SIZE_LIMIT = 200 * 1024 * 1024
SNIPPET_CONTEXT = 3

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.CALL_PHONE",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.GET_ACCOUNTS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.USE_BIOMETRIC",
    "android.permission.USE_FINGERPRINT",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
}

IOS_SENSITIVE_USAGE_KEYS = {
    "NSCameraUsageDescription":                     "Camera",
    "NSMicrophoneUsageDescription":                 "Microphone",
    "NSLocationWhenInUseUsageDescription":          "Location",
    "NSLocationAlwaysUsageDescription":             "Location (Background)",
    "NSContactsUsageDescription":                   "Contacts",
    "NSPhotoLibraryUsageDescription":               "Photo Library",
    "NSLocationAlwaysAndWhenInUseUsageDescription": "Location (Always)",
    "NSHealthShareUsageDescription":                "Health Data",
    "NSHealthUpdateUsageDescription":               "Health Data (Write)",
    "NSBluetoothAlwaysUsageDescription":            "Bluetooth",
    "NSFaceIDUsageDescription":                     "Face ID",
    "NSSpeechRecognitionUsageDescription":          "Speech Recognition",
    "NSMotionUsageDescription":                     "Motion & Fitness",
}


def decode_axml_manifest(manifest_bytes, apk_filepath, debug):
    # Strategy 1: androguard new API
    try:
        from androguard.core.axml import AXMLPrinter
        decoded = AXMLPrinter(manifest_bytes).get_xml()
        if decoded:
            manifest_text = decoded.decode("utf-8", errors="ignore")
            if "allowBackup" in manifest_text or "application" in manifest_text:
                debug["manifest_decode_method"] = "androguard_axml"
                return manifest_text
    except Exception:
        pass

    # Strategy 1b: androguard legacy API
    try:
        from androguard.core.bytecodes.axml import AXMLPrinter
        decoded = AXMLPrinter(manifest_bytes).get_xml()
        if decoded:
            manifest_text = decoded.decode("utf-8", errors="ignore")
            if "allowBackup" in manifest_text or "application" in manifest_text:
                debug["manifest_decode_method"] = "androguard_axml_legacy"
                return manifest_text
    except Exception:
        pass

    # Strategy 2: apktool
    try:
        tmp_out = tempfile.mkdtemp(prefix="vulnscan_manifest_")
        subprocess.run(
            ["apktool", "d", "-f", "-s", "-o", tmp_out, apk_filepath],
            capture_output=True,
            timeout=90,
        )
        decoded_path = os.path.join(tmp_out, "AndroidManifest.xml")
        if os.path.exists(decoded_path):
            with open(decoded_path, "r", encoding="utf-8", errors="ignore") as mf:
                manifest_text = mf.read()
            shutil.rmtree(tmp_out, ignore_errors=True)
            if manifest_text.strip():
                debug["manifest_decode_method"] = "apktool"
                return manifest_text
        shutil.rmtree(tmp_out, ignore_errors=True)
    except Exception:
        pass

    # Strategy 3: raw string extraction (last resort)
    debug["manifest_decode_method"] = "raw_strings"
    return "\n".join(extract_strings(manifest_bytes))


def build_line_index(content):
    return content.splitlines()


def find_first_match_line(content, pattern):
    for i, line in enumerate(content.splitlines(), start=1):
        if pattern.search(line):
            return i
    return None


def extract_snippet(lines, match_line, context=SNIPPET_CONTEXT):
    total   = len(lines)
    start   = max(1,         match_line - context)
    end     = min(total + 1, match_line + context + 1)
    snippet = []
    for ln in range(start, end):
        snippet.append({
            "line":          ln,
            "content":       lines[ln - 1],
            "is_vulnerable": ln == match_line,
        })
    return snippet


def attach_location(block, pattern_str):
    content = block.get("content", "")
    if not content:
        return block
    try:
        pat        = re.compile(pattern_str, re.IGNORECASE)
        match_line = find_first_match_line(content, pat)
        if match_line is not None:
            lines = build_line_index(content)
            block = dict(block)
            block["match_line"] = match_line
            block["snippet"]    = extract_snippet(lines, match_line)
    except re.error:
        pass
    return block


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_dir(path):
    h = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel  = os.path.relpath(full, path)
            h.update(rel.encode())
            try:
                h.update(str(os.path.getsize(full)).encode())
            except OSError:
                pass
    return h.hexdigest()


def extract_strings(data, min_len=6):
    pattern = re.compile(rb'[ -~]{' + str(min_len).encode() + rb',}')
    return [m.group().decode("ascii", errors="ignore") for m in pattern.finditer(data)]


def is_likely_text_file(filepath):
    try:
        with open(filepath, "rb") as f:
            chunk = f.read(512)
        non_printable = sum(1 for b in chunk if b < 9 or (14 <= b <= 31) or b == 127)
        return non_printable / max(len(chunk), 1) < 0.30
    except Exception:
        return False


def is_zip_file(filepath):
    try:
        with open(filepath, "rb") as f:
            magic = f.read(4)
        return magic == b"PK\x03\x04"
    except Exception:
        return False


def detect_repo_type(repo_dir):
    has_android = has_ios = has_flutter = has_rn = False
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in REPO_SKIP_DIRS]
        for f in files:
            lower = f.lower()
            if lower.endswith((".kt", ".java")) or lower in ("androidmanifest.xml", "build.gradle"):
                has_android = True
            if lower.endswith(".swift") or lower in ("podfile", "cartfile") or lower.endswith(".xcodeproj"):
                has_ios = True
            if lower == "pubspec.yaml":
                has_flutter = True
            if lower == "package.json":
                try:
                    with open(os.path.join(root, f), "r", encoding="utf-8", errors="ignore") as fh:
                        if "react-native" in fh.read():
                            has_rn = True
                except Exception:
                    pass
        if has_android and has_ios:
            break
    if has_flutter:              return "flutter"
    if has_rn:                   return "react_native"
    if has_android and has_ios:  return "both"
    if has_android:              return "android"
    if has_ios:                  return "ios"
    return "unknown"


def extract_repo_permissions(extracted_texts):
    permissions = []
    seen        = set()
    for block in extracted_texts:
        source  = block.get("source", "")
        content = block.get("content", "")
        if "androidmanifest" in source.lower():
            for perm in re.findall(r'android\.permission\.[A-Z_]+', content):
                if perm not in seen:
                    seen.add(perm)
                    permissions.append({"name": perm, "dangerous": perm in DANGEROUS_PERMISSIONS})
        if source.lower().endswith((".plist", ".strings")):
            for key, label in IOS_SENSITIVE_USAGE_KEYS.items():
                if key in content and key not in seen:
                    seen.add(key)
                    permissions.append({"name": key, "label": label, "dangerous": True})
    return permissions


def extract_strings_from_binary_artifact(filepath, rel_path, debug):
    results = []
    lower   = filepath.lower()
    try:
        if lower.endswith(".dex"):
            with open(filepath, "rb") as f:
                data = f.read()
            content = "\n".join(extract_strings(data, min_len=6))
            if content.strip():
                results.append({"source": f"repo-binary/{rel_path}", "content": content})
            debug["binary_artifacts_scanned"] = debug.get("binary_artifacts_scanned", 0) + 1
            return results

        if not is_zip_file(filepath):
            return results

        with zipfile.ZipFile(filepath, "r") as z:
            names     = z.namelist()
            dex_files = [n for n in names if re.match(r'classes\d*\.dex$', n)]

            for dex in dex_files:
                try:
                    data    = z.read(dex)
                    content = "\n".join(extract_strings(data, min_len=6))
                    if content.strip():
                        results.append({"source": f"repo-binary/{rel_path}/{dex}", "content": content})
                except Exception:
                    continue

            if "AndroidManifest.xml" in names:
                try:
                    manifest_bytes = z.read("AndroidManifest.xml")
                    _dbg           = {}
                    manifest_text  = decode_axml_manifest(manifest_bytes, filepath, _dbg)
                    if manifest_text.strip():
                        results.append({
                            "source":  f"repo-binary/{rel_path}/AndroidManifest.xml",
                            "content": manifest_text,
                        })
                except Exception:
                    pass

            for name in names:
                if not any(name.lower().endswith(ext) for ext in TEXT_EXTENSIONS):
                    continue
                try:
                    content = z.read(name).decode("utf-8", errors="ignore")
                    if content.strip():
                        results.append({"source": f"repo-binary/{rel_path}/{name}", "content": content})
                except Exception:
                    continue

        debug["binary_artifacts_scanned"] = debug.get("binary_artifacts_scanned", 0) + 1

    except Exception:
        pass

    return results


def scan_repo(repo_dir, debug):
    extracted_text = []
    total = scanned = skipped = 0
    source_ext_set = set(SOURCE_EXTENSIONS)

    for root, dirs, files in os.walk(repo_dir):
        rel_root = os.path.relpath(root, repo_dir)
        parts    = rel_root.split(os.sep)

        dirs[:] = sorted([
            d for d in dirs
            if d not in REPO_SKIP_DIRS
            and not (d in BUILD_NOISE_DIRS and "build" in parts)
        ])

        for filename in files:
            total    += 1
            filepath  = os.path.join(root, filename)
            lower     = filename.lower()
            _, ext    = os.path.splitext(lower)

            if ext in BINARY_ARTIFACT_EXTENSIONS:
                try:
                    file_size = os.path.getsize(filepath)
                    if 0 < file_size <= BINARY_ARTIFACT_SIZE_LIMIT:
                        rel_path       = os.path.relpath(filepath, repo_dir).replace("\\", "/")
                        artifact_texts = extract_strings_from_binary_artifact(filepath, rel_path, debug)
                        extracted_text.extend(artifact_texts)
                        scanned += 1
                    else:
                        skipped += 1
                except OSError:
                    skipped += 1
                continue

            is_known_ext      = ext in source_ext_set
            is_secret_dotfile = (
                not ext and lower in {".env", "dockerfile", "makefile", "rakefile", "gemfile", "procfile", "brewfile"}
            ) or lower.startswith(".env")

            if not is_known_ext and not is_secret_dotfile:
                skipped += 1
                continue

            try:
                file_size = os.path.getsize(filepath)
                if file_size > REPO_FILE_SIZE_LIMIT or file_size == 0:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue

            if not is_likely_text_file(filepath):
                skipped += 1
                continue

            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                if not content.strip():
                    skipped += 1
                    continue
                rel_path = os.path.relpath(filepath, repo_dir).replace("\\", "/")
                extracted_text.append({
                    "source":  "repo/" + rel_path,
                    "content": content,
                    "lines":   content.splitlines(),
                })
                scanned += 1
            except Exception:
                skipped += 1
                continue

    debug["files_total"]              = total
    debug["files_scanned_text"]       = scanned
    debug["files_skipped"]            = skipped
    debug["binary_artifacts_scanned"] = debug.get("binary_artifacts_scanned", 0)

    permissions = extract_repo_permissions(extracted_text)
    return extracted_text, permissions


def get_permissions_fast(filepath):
    try:
        from androguard.core.apk import APK
        a     = APK(filepath)
        perms = a.get_permissions()
        return [{"name": p, "dangerous": p in DANGEROUS_PERMISSIONS} for p in sorted(set(perms))]
    except ImportError:
        try:
            from androguard.core.bytecodes.apk import APK
            a     = APK(filepath)
            perms = a.get_permissions()
            return [{"name": p, "dangerous": p in DANGEROUS_PERMISSIONS} for p in sorted(set(perms))]
        except Exception:
            return []
    except Exception:
        return []


def get_permissions_fallback(manifest_bytes):
    strings = extract_strings(manifest_bytes, min_len=6)
    joined  = "\n".join(strings)
    perms   = sorted(set(re.findall(r'android\.permission\.[A-Z_]+', joined)))
    return [{"name": p, "dangerous": p in DANGEROUS_PERMISSIONS} for p in perms]


def run_jadx(filepath, output_dir):
    try:
        if not os.path.isfile(JADX_PATH):
            return False
        subprocess.run(
            [JADX_PATH, "--deobf", "--show-bad-code", "--no-res", "-j", "4", "-d", output_dir, filepath],
            capture_output=True,
            timeout=240,
        )
        return os.path.isdir(output_dir) and any(True for _ in os.scandir(output_dir))
    except (subprocess.TimeoutExpired, Exception):
        return False


def scan_jadx_output(output_dir):
    results         = []
    java_extensions = (".java", ".kt", ".gradle", ".xml", ".json", ".properties")
    for root, dirs, files in os.walk(output_dir):
        dirs[:] = [d for d in dirs if d not in ("build", ".gradle", "gradle")]
        for filename in files:
            if not any(filename.endswith(ext) for ext in java_extensions):
                continue
            filepath = os.path.join(root, filename)
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                if content.strip():
                    rel_path = os.path.relpath(filepath, output_dir)
                    results.append({
                        "source":  "jadx/" + rel_path,
                        "content": content,
                        "lines":   content.splitlines(),
                    })
            except Exception:
                continue
    return results


def scan_apk(filepath, file_size, debug):
    extracted_text = []
    permissions    = []
    is_large       = file_size >= LARGE_APK_THRESHOLD
    jadx_dir       = None

    debug["large_apk_mode"] = is_large

    # Permissions via androguard
    permissions = get_permissions_fast(filepath)
    if permissions:
        debug["androguard_used"] = True

    # JADX decompilation
    try:
        jadx_dir     = tempfile.mkdtemp(prefix="vulnscan_jadx_")
        jadx_success = run_jadx(filepath, jadx_dir)
        if jadx_success:
            jadx_results = scan_jadx_output(jadx_dir)
            if jadx_results:
                debug["jadx_used"]          = True
                debug["jadx_files_scanned"] = len(jadx_results)
                extracted_text.extend(jadx_results)
    except Exception:
        jadx_success = False
    finally:
        if jadx_dir and os.path.isdir(jadx_dir):
            shutil.rmtree(jadx_dir, ignore_errors=True)

    # APK zip contents
    try:
        with zipfile.ZipFile(filepath, "r") as z:
            names = z.namelist()
            debug["files_total"] = len(names)

            # FIX: decode binary AXML manifest properly
            # The AndroidManifest.xml inside an APK is binary AXML format — NOT plain XML.
            # We decode it to proper XML first (androguard -> apktool -> raw string fallback).
            if "AndroidManifest.xml" in names:
                debug["manifest_found"] = True
                manifest_bytes = z.read("AndroidManifest.xml")
                if not permissions:
                    permissions = get_permissions_fallback(manifest_bytes)

                manifest_text = decode_axml_manifest(manifest_bytes, filepath, debug)

                extracted_text.append({
                    "source":  "AndroidManifest.xml",
                    "content": manifest_text,
                    "lines":   manifest_text.splitlines(),
                })

            # DEX files (binary string extraction)
            dex_files = [n for n in names if re.match(r'classes\d*\.dex$', n)]
            for dex in dex_files:
                debug["dex_files_scanned"] = debug.get("dex_files_scanned", 0) + 1
                try:
                    data    = z.read(dex)
                    content = "\n".join(extract_strings(data, min_len=6))
                    extracted_text.append({"source": dex, "content": content})
                except Exception:
                    continue

            # Text files inside APK
            for name in names:
                if not any(name.lower().endswith(ext) for ext in TEXT_EXTENSIONS):
                    continue
                if is_large and any(name.lower().endswith(ext) for ext in ASSET_EXTENSIONS_TO_SKIP):
                    debug["files_skipped"] = debug.get("files_skipped", 0) + 1
                    continue
                debug["files_scanned_text"] = debug.get("files_scanned_text", 0) + 1
                try:
                    content = z.read(name).decode("utf-8", errors="ignore")
                    extracted_text.append({
                        "source":  name,
                        "content": content,
                        "lines":   content.splitlines(),
                    })
                except Exception:
                    continue

    except zipfile.BadZipFile:
        raise ValueError("Invalid or corrupt APK file")

    return extracted_text, permissions


def extract_ipa_permissions(info_plist_content):
    permissions = []
    for key, label in IOS_SENSITIVE_USAGE_KEYS.items():
        if key in info_plist_content:
            permissions.append({"name": key, "label": label, "dangerous": True})
    return permissions


def scan_ipa(filepath, file_size, debug):
    extracted_text = []
    permissions    = []
    is_large       = file_size >= LARGE_APK_THRESHOLD

    debug["large_apk_mode"] = is_large
    debug["ipa_mode"]       = True

    try:
        with zipfile.ZipFile(filepath, "r") as z:
            names = z.namelist()
            debug["files_total"] = len(names)

            for name in names:
                lower = name.lower()

                if is_large and any(lower.endswith(ext) for ext in ASSET_EXTENSIONS_TO_SKIP):
                    debug["files_skipped"] = debug.get("files_skipped", 0) + 1
                    continue

                if lower.endswith("info.plist"):
                    try:
                        raw = z.read(name)
                        try:
                            content = raw.decode("utf-8", errors="ignore")
                        except Exception:
                            content = "\n".join(extract_strings(raw))
                        extracted_text.append({
                            "source":  name,
                            "content": content,
                            "lines":   content.splitlines(),
                        })
                        if not permissions:
                            permissions = extract_ipa_permissions(content)
                            debug["manifest_found"] = True
                    except Exception:
                        pass
                    continue

                if any(lower.endswith(ext) for ext in TEXT_EXTENSIONS):
                    debug["files_scanned_text"] = debug.get("files_scanned_text", 0) + 1
                    try:
                        content = z.read(name).decode("utf-8", errors="ignore")
                        if content.strip():
                            extracted_text.append({
                                "source":  name,
                                "content": content,
                                "lines":   content.splitlines(),
                            })
                    except Exception:
                        pass
                    continue

                if "payload/" in lower and lower.endswith((".dylib", ".framework", ".macho", "")):
                    parts = name.split("/")
                    if len(parts) >= 3 and "." not in parts[-1]:
                        try:
                            data    = z.read(name)
                            content = "\n".join(extract_strings(data, min_len=8))
                            if content.strip():
                                extracted_text.append({"source": name, "content": content})
                                debug["dex_files_scanned"] = debug.get("dex_files_scanned", 0) + 1
                        except Exception:
                            pass

    except zipfile.BadZipFile:
        raise ValueError("Invalid or corrupt IPA file")

    return extracted_text, permissions


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No file or directory path provided"}))
        sys.exit(1)

    target = os.path.abspath(os.path.expanduser(sys.argv[1]))

    if not os.path.exists(target):
        print(json.dumps({"error": "Path not found", "path": target}))
        sys.exit(1)

    debug = {
        "files_total":              0,
        "files_scanned_text":       0,
        "dex_files_scanned":        0,
        "files_skipped":            0,
        "large_apk_mode":           False,
        "manifest_found":           False,
        "manifest_decode_method":   None,
        "androguard_used":          False,
        "jadx_used":                False,
        "jadx_files_scanned":       0,
        "ipa_mode":                 False,
        "repo_mode":                False,
        "binary_artifacts_scanned": 0,
        "file_type": "repo" if os.path.isdir(target) else os.path.splitext(target)[1].lower(),
    }

    try:
        if os.path.isdir(target):
            debug["repo_mode"] = True
            repo_type          = detect_repo_type(target)
            debug["repo_type"] = repo_type
            extracted_text, permissions = scan_repo(target, debug)
            dir_size = sum(
                os.path.getsize(os.path.join(r, f))
                for r, _, files in os.walk(target)
                for f in files
                if not any(d in REPO_SKIP_DIRS for d in r.split(os.sep))
            )
            file_info = {
                "name":        os.path.basename(target),
                "size":        dir_size,
                "hash_sha256": sha256_dir(target),
                "type":        f"Repository ({repo_type.title()})",
                "repo_type":   repo_type,
            }
            scan_type = "repo"

        elif target.lower().endswith(".ipa"):
            file_size = os.path.getsize(target)
            extracted_text, permissions = scan_ipa(target, file_size, debug)
            file_info = {
                "name":        os.path.basename(target),
                "size":        file_size,
                "hash_sha256": sha256_file(target),
                "type":        "IPA (iOS)",
            }
            scan_type = "ipa"

        else:
            # APK
            file_size = os.path.getsize(target)
            extracted_text, permissions = scan_apk(target, file_size, debug)

            package_name = "Unknown"
            try:
                from androguard.core.apk import APK as _APK
                package_name = _APK(target).get_package() or "Unknown"
            except Exception:
                try:
                    from androguard.core.bytecodes.apk import APK as _APK
                    package_name = _APK(target).get_package() or "Unknown"
                except Exception:
                    try:
                        with zipfile.ZipFile(target, "r") as _z:
                            if "AndroidManifest.xml" in _z.namelist():
                                _raw = _z.read("AndroidManifest.xml")
                                _m   = re.search(
                                    rb'package\x00([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+)',
                                    _raw,
                                )
                                if _m:
                                    package_name = _m.group(1).decode("utf-8", errors="ignore")
                    except Exception:
                        pass

            file_info = {
                "name":         os.path.basename(target),
                "size":         file_size,
                "hash_sha256":  sha256_file(target),
                "type":         "APK (Android)",
                "package_name": package_name,
            }
            scan_type = "apk"

    except ValueError as e:
        print(json.dumps({"error": str(e)}))
        sys.exit(1)
    except Exception as e:
        print(json.dumps({"error": str(e)}))
        sys.exit(1)

    slim_texts = []
    for block in extracted_text:
        lines = block.get("lines")
        out   = {"source": block["source"], "content": block["content"]}
        if lines is not None and len(lines) <= 2000:
            out["lines"] = lines
        slim_texts.append(out)

    output = {
        "status":         "extracted",
        "scan_id":        str(uuid.uuid4())[:8],
        "timestamp":      datetime.now().isoformat(),
        "scan_type":      scan_type,
        "file_info":      file_info,
        "permissions":    permissions,
        "extracted_text": slim_texts,
        "debug":          debug,
    }

    print(json.dumps(output))


if __name__ == "__main__":
    main()