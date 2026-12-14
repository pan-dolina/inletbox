/**
 * Names for files and cases once they leave the application and land on somebody's disk
 * (the rsync tree, the sync list). The original names come from uploaders: they may repeat,
 * or contain characters Windows refuses, or be longer than a file system allows.
 */
// eslint-disable-next-line no-control-regex
const UNPORTABLE = /[\x00-\x1f\x7f<>:"/\\|?*]/g;
/** ext4 and most others allow 255 bytes; this leaves room for a suffix. */
const MAX_BYTES = 200;

function cut(s: string, bytes: number): string {
  let out = '';
  let used = 0;
  for (const ch of s) {
    used += Buffer.byteLength(ch);
    if (used > bytes) break;
    out += ch;
  }
  return out;
}

function splitExt(name: string): [string, string] {
  const dot = name.lastIndexOf('.');
  return dot > 0 && name.length - dot <= 16 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
}

export function portableName(raw: string): string {
  // Trailing dots and spaces are dropped by Windows; a leading dot would hide the file or be "..".
  const clean = raw.normalize('NFC').replace(UNPORTABLE, '_').replace(/^[.\s]+|[.\s]+$/g, '');
  const [stem, ext] = splitExt(clean);
  return cut(stem, MAX_BYTES - Buffer.byteLength(ext)) + ext || 'unnamed';
}

/**
 * One distinct name per file. The first file to carry a name keeps it, later ones get their
 * id appended, so adding files never renames (and so never re-downloads) an earlier one.
 * Names differing only in case count as the same: macOS and Windows would overwrite one.
 */
export function exportNames(files: Array<{ id: string; original_name: string; completed_at: string | null }>): Map<string, string> {
  const ordered = [...files].sort((a, b) => (a.completed_at ?? '').localeCompare(b.completed_at ?? '') || a.id.localeCompare(b.id));
  const taken = new Set<string>();
  const names = new Map<string, string>();
  for (const f of ordered) {
    let name = portableName(f.original_name);
    if (taken.has(name.toLowerCase())) {
      const [stem, ext] = splitExt(name);
      name = `${stem} (${f.id})${ext}`;
    }
    taken.add(name.toLowerCase());
    names.set(f.id, name);
  }
  return names;
}
