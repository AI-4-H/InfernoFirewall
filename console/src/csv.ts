// CSV export cells. A cell that begins with = + - @ or a tab or CR is read as
// a formula by spreadsheet importers when the file is opened; the leading
// apostrophe keeps it plain text. Quoting is the usual CSV rule.
export function csvCell(v: unknown): string {
  const s = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
  const text = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}
