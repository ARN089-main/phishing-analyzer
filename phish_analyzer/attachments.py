"""Static attachment checks (in memory only — files are never saved or run)."""

from dataclasses import dataclass, field
import hashlib
import io
import zipfile

from .models import Finding
from .parser import ParsedEmail

HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".msi", ".msp", ".lnk", ".iso", ".img", ".vhd", ".chm",
    ".jar", ".pif", ".cpl", ".reg",
}

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}
SCRIPT_HTML_EXTENSIONS = {".html", ".htm", ".svg"}

# Magic bytes at the start of common file types
MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"MZ", "Windows executable (PE/EXE/DLL)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP / Office OpenXML archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Legacy Office document (OLE)"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
]


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size: int
    md5: str
    sha1: str
    sha256: str
    detected_type: str
    extensions: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class AttachmentAnalysis:
    items: list[AttachmentInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _detect_file_type(data: bytes) -> str:
    for sig, label in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return label
    # Catch simple HTML / script payloads
    head = data[:256].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script", b"<svg")):
        return "HTML/SVG markup"
    if head.startswith((b"#!/", b"@echo off")):
        return "Shell/batch script"
    return "unknown"


def _get_extensions(filename: str) -> list[str]:
    lower = filename.lower().strip()
    parts = lower.split(".")
    if len(parts) < 2:
        return []
    return ["." + p for p in parts[1:] if p]


def _inspect_zip(data: bytes) -> tuple[bool, list[str]]:
    """Return (is_encrypted, risky_members) without extracting anything."""
    encrypted = False
    risky_members: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.flag_bits & 0x1:
                    encrypted = True
                member_exts = _get_extensions(info.filename)
                if member_exts and member_exts[-1] in (HIGH_RISK_EXTENSIONS | MACRO_EXTENSIONS):
                    risky_members.append(info.filename)
    except (zipfile.BadZipFile, RuntimeError, OSError):
        pass
    return encrypted, risky_members


def analyze_attachments(email: ParsedEmail) -> AttachmentAnalysis:
    result = AttachmentAnalysis()

    for att in email.attachments:
        md5 = hashlib.md5(att.data).hexdigest()
        sha1 = hashlib.sha1(att.data).hexdigest()
        sha256 = hashlib.sha256(att.data).hexdigest()
        detected = _detect_file_type(att.data)
        exts = _get_extensions(att.filename)
        final_ext = exts[-1] if exts else ""
        notes: list[str] = []

        # Rule: double extension hiding a risky final extension (e.g. invoice.pdf.exe)
        if len(exts) >= 2 and final_ext in (HIGH_RISK_EXTENSIONS | MACRO_EXTENSIONS | SCRIPT_HTML_EXTENSIONS):
            notes.append(f"Double extension ({''.join(exts[-2:])})")
            result.findings.append(
                Finding(
                    rule_id="ATT-001",
                    category="Attachments",
                    title="Double extension hides a risky file type",
                    severity="high",
                    points=35,
                    evidence=f"{att.filename} (sha256={sha256[:16]}...)",
                    explanation="Attackers name malware like 'invoice.pdf.exe' to trick users who hide extensions.",
                    mitre="T1566.001",
                )
            )
        elif final_ext in HIGH_RISK_EXTENSIONS:
            notes.append(f"High-risk extension ({final_ext})")
            result.findings.append(
                Finding(
                    rule_id="ATT-002",
                    category="Attachments",
                    title=f"High-risk executable/script attachment ({final_ext})",
                    severity="high",
                    points=30,
                    evidence=f"{att.filename} (sha256={sha256[:16]}...)",
                    explanation="This file type can run code or mount payloads directly when opened.",
                    mitre="T1566.001",
                )
            )
        elif final_ext in MACRO_EXTENSIONS:
            notes.append(f"Macro-enabled Office file ({final_ext})")
            result.findings.append(
                Finding(
                    rule_id="ATT-003",
                    category="Attachments",
                    title=f"Macro-enabled Office attachment ({final_ext})",
                    severity="high",
                    points=25,
                    evidence=f"{att.filename} (sha256={sha256[:16]}...)",
                    explanation="Macro-enabled documents are commonly used to download or run malware.",
                    mitre="T1566.001",
                )
            )
        elif final_ext in SCRIPT_HTML_EXTENSIONS:
            snippet = att.data[:4096].lower()
            has_smuggle = any(
                kw in snippet for kw in (b"atob(", b"blob(", b"<input", b"type=\"password\"", b"type='password'", b"document.write")
            )
            notes.append("HTML/SVG attachment")
            if has_smuggle:
                notes.append("Contains script/form indicators")
                result.findings.append(
                    Finding(
                        rule_id="ATT-004",
                        category="Attachments",
                        title="HTML/SVG attachment contains password-form or smuggling code",
                        severity="high",
                        points=30,
                        evidence=f"{att.filename} (sha256={sha256[:16]}...)",
                        explanation="Phishers attach HTML files to show fake login screens or assemble payloads locally.",
                        mitre="T1027.006",
                    )
                )
            else:
                result.findings.append(
                    Finding(
                        rule_id="ATT-004B",
                        category="Attachments",
                        title="HTML/SVG attachment present",
                        severity="medium",
                        points=12,
                        evidence=f"{att.filename} (sha256={sha256[:16]}...)",
                        explanation="HTML and SVG attachments are frequently used for phishing portals.",
                        mitre="T1566.001",
                    )
                )

        # Rule: content header / extension does not match actual magic bytes
        claims_pdf = final_ext == ".pdf" or att.content_type == "application/pdf"
        claims_image = final_ext in {".png", ".jpg", ".jpeg", ".gif"} or att.content_type.startswith("image/")
        if claims_pdf and detected not in {"PDF document", "unknown"}:
            notes.append(f"Mismatch: claims PDF, actually {detected}")
            result.findings.append(
                Finding(
                    rule_id="ATT-005",
                    category="Attachments",
                    title="Attachment file header does not match PDF type",
                    severity="high",
                    points=35,
                    evidence=f"{att.filename} | declared={att.content_type} | detected={detected}",
                    explanation="Renaming an executable or archive to .pdf is a classic evasion technique.",
                    mitre="T1036.008",
                )
            )
        elif claims_image and detected in {"Windows executable (PE/EXE/DLL)", "Linux executable (ELF)", "HTML/SVG markup"}:
            notes.append(f"Mismatch: claims image, actually {detected}")
            result.findings.append(
                Finding(
                    rule_id="ATT-005",
                    category="Attachments",
                    title="Attachment file header does not match image type",
                    severity="high",
                    points=35,
                    evidence=f"{att.filename} | declared={att.content_type} | detected={detected}",
                    explanation="The file pretends to be an image, but its bytes look like an executable or script.",
                    mitre="T1036.008",
                )
            )

        # Inspect ZIP archives safely without unpacking
        if final_ext == ".zip" or detected == "ZIP / Office OpenXML archive":
            if final_ext == ".zip":
                encrypted, risky_members = _inspect_zip(att.data)
                if encrypted:
                    notes.append("Password-protected ZIP")
                    result.findings.append(
                        Finding(
                            rule_id="ATT-006",
                            category="Attachments",
                            title="Password-protected ZIP attachment",
                            severity="medium",
                            points=18,
                            evidence=f"{att.filename} (sha256={sha256[:16]}...)",
                            explanation="Passwords hide archive contents from email scanners and antivirus tools.",
                            mitre="T1027",
                        )
                    )
                if risky_members:
                    notes.append(f"Risky files inside ZIP: {', '.join(risky_members[:3])}")
                    result.findings.append(
                        Finding(
                            rule_id="ATT-007",
                            category="Attachments",
                            title="ZIP archive contains risky executable/script files",
                            severity="high",
                            points=30,
                            evidence=f"{att.filename} -> {', '.join(risky_members[:5])}",
                            explanation="Risky file types hidden inside a ZIP often bypass simple extension filters.",
                            mitre="T1566.001",
                        )
                    )

        # Note other archive types for analyst review
        elif final_ext in ARCHIVE_EXTENSIONS:
            notes.append(f"Archive file ({final_ext})")
            result.findings.append(
                Finding(
                    rule_id="ATT-008",
                    category="Attachments",
                    title=f"Archive attachment ({final_ext}) needs manual review",
                    severity="low",
                    points=8,
                    evidence=f"{att.filename} (sha256={sha256[:16]}...)",
                    explanation="Archive files can wrap malicious payloads; verify contents safely before opening.",
                )
            )

        result.items.append(
            AttachmentInfo(
                filename=att.filename,
                content_type=att.content_type,
                size=att.size,
                md5=md5,
                sha1=sha1,
                sha256=sha256,
                detected_type=detected,
                extensions=exts,
                notes=notes,
            )
        )

    return result
