// Safe client-side export & reusable selection button helpers (Zero innerHTML / Zero eval)

export function createEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function escapeCsvCell(val: unknown): string {
  const s = String(val ?? '');
  if (/[",\n\r]/.test(s)) {
    return `"${s.replaceAll('"', '""')}"`;
  }
  return s;
}

export function buildCsv(headers: string[], rows: Array<Array<unknown>>): string {
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  return lines.join('\n');
}

export function makeChipButton(
  label: string,
  active: boolean,
  onClick: () => void,
  tone: 'default' | 'danger' | 'gold' | 'emerald' | 'cyan' = 'default',
): HTMLButtonElement {
  const cls = [
    'omni-chip',
    active ? 'omni-chip--active' : '',
    tone !== 'default' ? `omni-chip--${tone}` : '',
  ]
    .filter(Boolean)
    .join(' ');
  const btn = createEl('button', cls, label);
  btn.type = 'button';
  btn.setAttribute('aria-pressed', String(active));
  btn.addEventListener('click', onClick);
  return btn;
}

export function makeActionButton(
  label: string,
  variant: 'primary' | 'cyan' | 'emerald' | 'gold' | 'danger' | 'ghost',
  onClick: () => void | Promise<void>,
  disabled = false,
): HTMLButtonElement {
  const btn = createEl('button', `omni-btn omni-btn--${variant}`, label);
  btn.type = 'button';
  btn.disabled = disabled;
  btn.addEventListener('click', () => {
    void onClick();
  });
  return btn;
}

export async function copyToClipboardWithFeedback(
  text: string,
  btn: HTMLButtonElement,
  defaultLabel: string,
): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy Failed';
  }
  window.setTimeout(() => {
    btn.textContent = defaultLabel;
  }, 1500);
}
