export function formatIST(raw) {
  if (!raw) return '-';
  let str = String(raw).trim();
  // SQLite and Postgres CURRENT_TIMESTAMP values are stored in UTC without a 'Z' suffix.
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/.test(str)) {
    str = str.replace(' ', 'T') + 'Z';
  } else if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(str)) {
    str += 'Z';
  }

  const date = new Date(str);
  if (Number.isNaN(date.getTime())) return String(raw);

  const formatted = new Intl.DateTimeFormat('en-IN', {
    timeZone: 'Asia/Kolkata',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: true,
  }).format(date);

  return `${formatted.replace(/\b(am|pm)\b/i, (m) => m.toUpperCase())} IST`;
}
