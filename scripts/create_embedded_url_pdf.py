from pathlib import Path


OUTPUT_PATH = Path("demo_assets/embedded-url-demo.pdf")
DEMO_URL = "https://demo.securechat.local/inspection-check"


def build_pdf_bytes(url: str) -> bytes:
    lines = [
        "%PDF-1.4",
        "1 0 obj",
        "<< /Type /Catalog /Pages 2 0 R >>",
        "endobj",
        "2 0 obj",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "endobj",
        "3 0 obj",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [5 0 R] >>",
        "endobj",
        "4 0 obj",
        "<< /Length 0 >>",
        "stream",
        "",
        "endstream",
        "endobj",
        "5 0 obj",
        f"<< /Type /Annot /Subtype /Link /Rect [72 720 240 740] /Border [0 0 0] /A << /S /URI /URI ({url}) >> >>",
        "endobj",
    ]

    pdf = bytearray()
    offsets = [0]

    for line in lines:
        offsets.append(len(pdf))
        pdf.extend(f"{line}\n".encode("ascii"))

    xref_offset = len(pdf)
    pdf.extend(b"xref\n")
    pdf.extend(b"0 6\n")
    pdf.extend(b"0000000000 65535 f \n")

    object_line_indexes = [1, 5, 8, 11, 17]
    for index in object_line_indexes:
        pdf.extend(f"{offsets[index]:010d} 00000 n \n".encode("ascii"))

    pdf.extend(b"trailer\n")
    pdf.extend(b"<< /Size 6 /Root 1 0 R >>\n")
    pdf.extend(b"startxref\n")
    pdf.extend(f"{xref_offset}\n".encode("ascii"))
    pdf.extend(b"%%EOF\n")
    return bytes(pdf)


def main() -> None:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_bytes(build_pdf_bytes(DEMO_URL))
    print(f"Created {OUTPUT_PATH}")
    print(f"Embedded URL: {DEMO_URL}")


if __name__ == "__main__":
    main()
