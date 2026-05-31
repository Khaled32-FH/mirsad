from mirsad.reporting import report  # noqa: F401

# pdf_report imported lazily by the CLI to avoid a hard reportlab dependency
# for users who only want JSON/Markdown output.
