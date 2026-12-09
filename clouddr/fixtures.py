"""Create synthetic branch data without overwriting existing files."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import io
import json


BRANCHES = ("bangalore", "chennai", "delhi", "hyderabad", "mumbai")
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
DOC_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
TYPE_NS = "http://schemas.openxmlformats.org/package/2006/content-types"


def _archive(files: dict[str, str]) -> bytes:
    output = io.BytesIO()
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for name, contents in files.items():
            info = ZipInfo(name)
            info.compress_type = ZIP_DEFLATED
            archive.writestr(info, contents.encode("utf-8"))
    return output.getvalue()


def _content_types(parts: dict[str, str]) -> str:
    declarations = "".join(
        f'<Override PartName="/{path}" ContentType="{content_type}"/>'
        for path, content_type in parts.items()
    )
    return (
        f'<Types xmlns="{TYPE_NS}">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f"{declarations}</Types>"
    )


def _office_relationship(target: str) -> str:
    return (
        f'<Relationships xmlns="{REL_NS}">'
        f'<Relationship Id="rId1" Type="{DOC_REL}/officeDocument" Target="{target}"/>'
        "</Relationships>"
    )


def _docx(branch: str) -> bytes:
    word = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    return _archive({
        "[Content_Types].xml": _content_types({
            "word/document.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        }),
        "_rels/.rels": _office_relationship("word/document.xml"),
        "word/document.xml": (
            f'<w:document xmlns:w="{word}"><w:body>'
            f"<w:p><w:r><w:t>{branch.title()} synthetic recovery handbook.</w:t></w:r></w:p>"
            "</w:body></w:document>"
        ),
    })


def _xlsx(branch: str) -> bytes:
    spreadsheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    return _archive({
        "[Content_Types].xml": _content_types({
            "xl/workbook.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
            "xl/worksheets/sheet1.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
        }),
        "_rels/.rels": _office_relationship("xl/workbook.xml"),
        "xl/workbook.xml": (
            f'<workbook xmlns="{spreadsheet}" xmlns:r="{DOC_REL}"><sheets>'
            '<sheet name="Items" sheetId="1" r:id="rId1"/></sheets></workbook>'
        ),
        "xl/_rels/workbook.xml.rels": (
            f'<Relationships xmlns="{REL_NS}">'
            f'<Relationship Id="rId1" Type="{DOC_REL}/worksheet" Target="worksheets/sheet1.xml"/>'
            "</Relationships>"
        ),
        "xl/worksheets/sheet1.xml": (
            f'<worksheet xmlns="{spreadsheet}"><sheetData><row r="1">'
            f'<c r="A1" t="inlineStr"><is><t>{branch.title()} synthetic inventory</t></is></c>'
            '</row><row r="2"><c r="A2"><v>42</v></c></row></sheetData></worksheet>'
        ),
    })


def _pdf(branch: str) -> bytes:
    text = f"BT /F1 12 Tf 36 140 Td ({branch.title()} synthetic status report.) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 360 180] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(text)} >>\nstream\n".encode() + text + b"\nendstream",
    ]
    output = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, value in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode() + value + b"\nendobj\n")
    xref = len(output)
    output.extend(b"xref\n0 6\n0000000000 65535 f \n")
    for offset in offsets:
        output.extend(f"{offset:010} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(output)


def _write_fixtures(root: Path, items: dict[str, bytes]) -> None:
    if root.is_symlink():
        raise ValueError("Fixture root cannot be a symlink")
    root.mkdir(parents=True, exist_ok=True)
    for name, payload in items.items():
        relative = Path(name)
        parent = root
        for part in relative.parts[:-1]:
            parent /= part
            if parent.is_symlink():
                raise ValueError("Fixture directory cannot be a symlink")
            parent.mkdir(exist_ok=True)
        target = root / relative
        try:
            with target.open("xb") as handle:
                handle.write(payload)
        except FileExistsError:
            if target.is_symlink() or not target.is_file() or target.read_bytes() != payload:
                raise FileExistsError(f"Refusing to replace fixture at {relative}") from None


def generate_fixtures(root: Path) -> None:
    """Idempotently generate seven valid, synthetic files under each branch slug."""
    for branch in BRANCHES:
        _write_fixtures(Path(root), {
            f"{branch}/README.txt": f"{branch.title()} synthetic disaster recovery training data.\n".encode(),
            f"{branch}/records/inventory.csv": b"item,quantity\nsample-notebook,42\n",
            f"{branch}/records/summary.json": json.dumps(
                {"branch": branch, "synthetic": True, "items": 42}, sort_keys=True
            ).encode() + b"\n",
            f"{branch}/reports/daily/status.pdf": _pdf(branch),
            f"{branch}/reports/daily/handbook.docx": _docx(branch),
            f"{branch}/reports/inventory.xlsx": _xlsx(branch),
            f"{branch}/exports/archive.zip": _archive({
                "reports/summary.txt": f"Benign compressed export for {branch.title()}.\n",
            }),
        })


def generate_malformed_fixtures(root: Path) -> None:
    """Provide invalid signatures for defensive tests in a separate, named directory."""
    target = Path(root)
    if any(part.casefold() in BRANCHES for part in target.resolve().parts):
        raise ValueError("Malformed fixtures must be kept outside branch data")
    _write_fixtures(target, {
        "invalid.pdf": b"This benign text intentionally has the wrong PDF extension.\n",
        "invalid.docx": b"This benign text intentionally has the wrong Word extension.\n",
        "invalid.xlsx": b"This benign text intentionally has the wrong Excel extension.\n",
    })
