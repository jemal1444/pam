import type { Asset, AuditEvent, RequestRecord, VaultItem } from '../types';

function neutralizeFormula(value: string): string {
  if (/^[=+\-@\t\r]/.test(value)) {
    return `'${value}`;
  }
  return value;
}

function csvCell(raw: string | number): string {
  const safe = neutralizeFormula(String(raw));
  return `"${safe.replace(/"/g, '""')}"`;
}

function xmlEscape(raw: string | number): string {
  return neutralizeFormula(String(raw))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function resolveChainLink(events: AuditEvent[], idx: number): 'GENESIS' | 'LINKED' | 'MISMATCH' {
  const ev = events[idx];
  if (idx === 0) {
    return /^0+$/.test(ev.previousHash) ? 'GENESIS' : 'LINKED';
  }
  return ev.previousHash === events[idx - 1].eventHash ? 'LINKED' : 'MISMATCH';
}

export function downloadAuditCsv(events: AuditEvent[], frameworkLabel: string): void {
  const ordered = [...events].sort((a, b) => a.id - b.id);
  const header = 'ID,TimestampUTC,Actor,EventType,Resource,Framework,Summary,ChainLink,PreviousHash,EventHash\n';
  const rows = ordered
    .map((e, idx) =>
      [
        e.id,
        e.createdAt,
        e.actor,
        e.eventType,
        `${e.resourceType}:${e.resourceId}`,
        e.framework,
        e.summary,
        resolveChainLink(ordered, idx),
        e.previousHash,
        e.eventHash,
      ]
        .map(csvCell)
        .join(','),
    )
    .join('\n');
  const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
  triggerDownload(blob, `bank-pam-audit-chain-${frameworkLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${dateStamp()}.csv`);
}

function pdfSafe(raw: string): string {
  // Restrict to printable ASCII (PDF standard Type1 Helvetica/Courier encoding) and escape delimiters
  return raw
    .replace(/[^\x20-\x7E]/g, '?')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapText(text: string, maxChars: number): string[] {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxChars) return [clean];
  const words = clean.split(' ');
  const lines: string[] = [];
  let current = '';
  for (const word of words) {
    if (!current) {
      current = word.length > maxChars ? word.slice(0, maxChars) : word;
    } else if (current.length + 1 + word.length <= maxChars) {
      current += ` ${word}`;
    } else {
      lines.push(current);
      current = word.length > maxChars ? word.slice(0, maxChars) : word;
    }
  }
  if (current) lines.push(current);
  return lines.slice(0, 3);
}

/**
 * Builds and downloads a multi-page landscape A4 PDF 1.4 containing the
 * cryptographically hash-chained audit ledger with SHA-256 link proofs.
 */
export function downloadAuditPdf({
  frameworkLabel,
  events,
  chainValid,
}: {
  frameworkLabel: string;
  events: AuditEvent[];
  chainValid: boolean | null;
}): void {
  const PAGE_W = 842;
  const PAGE_H = 595;
  const MARGIN_X = 32;
  const TABLE_W = PAGE_W - MARGIN_X * 2;
  const ordered = [...events].sort((a, b) => a.id - b.id);
  const headHash = ordered.length > 0 ? ordered[ordered.length - 1].eventHash : 'N/A';
  const genesisHash = ordered.length > 0 ? ordered[0].previousHash : 'N/A';
  const generatedUtc = new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
  const integrityText =
    chainValid === null ? 'PENDING VERIFY' : chainValid ? 'VERIFIED INTACT' : 'MISMATCH DETECTED';

  const pages: string[] = [];
  let commands: string[] = [];
  let y = PAGE_H;

  const drawText = (x: number, ty: number, text: string, font: 'F1' | 'F2' | 'F3', size: number, rgb = '0.09 0.13 0.22') => {
    commands.push(`BT /${font} ${size} Tf ${rgb} rg ${x.toFixed(1)} ${ty.toFixed(1)} Td (${pdfSafe(text)}) Tj ET`);
  };

  const drawRect = (x: number, ry: number, w: number, h: number, fillRgb: string) => {
    commands.push(`${fillRgb} rg ${x.toFixed(1)} ${ry.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re f`);
  };

  const drawLine = (x1: number, y1: number, x2: number, y2: number, strokeRgb = '0.82 0.85 0.90', width = 0.5) => {
    commands.push(`${strokeRgb} RG ${width} w ${x1.toFixed(1)} ${y1.toFixed(1)} m ${x2.toFixed(1)} ${y2.toFixed(1)} l S`);
  };

  // Column x positions across 778pt table width
  const cols = [
    { label: '#', x: MARGIN_X + 4, w: 24 },
    { label: 'TIMESTAMP (UTC)', x: MARGIN_X + 30, w: 94 },
    { label: 'ACTOR', x: MARGIN_X + 126, w: 72 },
    { label: 'EVENT TYPE', x: MARGIN_X + 200, w: 108 },
    { label: 'FRAMEWORK', x: MARGIN_X + 310, w: 74 },
    { label: 'SUMMARY', x: MARGIN_X + 386, w: 210 },
    { label: 'PREV HASH', x: MARGIN_X + 600, w: 84 },
    { label: 'EVENT HASH', x: MARGIN_X + 688, w: 86 },
  ];

  const startPage = (isFirst: boolean) => {
    commands = [];
    // Header banner
    drawRect(0, PAGE_H - 58, PAGE_W, 58, '0.06 0.09 0.16');
    drawText(MARGIN_X, PAGE_H - 26, 'BANK PAM - Cryptographically Hash-Chained Audit Ledger', 'F2', 14, '1 1 1');
    drawText(MARGIN_X, PAGE_H - 42, `Framework Scope: ${frameworkLabel}  |  Generated: ${generatedUtc}`, 'F1', 8.5, '0.78 0.84 0.93');
    const badgeColor = chainValid === false ? '0.88 0.25 0.25' : chainValid === true ? '0.06 0.65 0.45' : '0.85 0.58 0.10';
    drawRect(PAGE_W - MARGIN_X - 122, PAGE_H - 42, 122, 22, badgeColor);
    drawText(PAGE_W - MARGIN_X - 112, PAGE_H - 34, integrityText, 'F2', 8.5, '1 1 1');

    y = PAGE_H - 74;

    if (isFirst) {
      drawRect(MARGIN_X, y - 34, TABLE_W, 38, '0.95 0.97 0.99');
      drawLine(MARGIN_X, y + 4, MARGIN_X + TABLE_W, y + 4, '0.80 0.85 0.92', 0.6);
      drawLine(MARGIN_X, y - 34, MARGIN_X + TABLE_W, y - 34, '0.80 0.85 0.92', 0.6);
      drawText(MARGIN_X + 10, y - 9, `TOTAL EVENTS: ${ordered.length}`, 'F2', 8, '0.12 0.22 0.37');
      drawText(MARGIN_X + 140, y - 9, `ALGORITHM: SHA-256 SEQUENTIAL CHAIN`, 'F2', 8, '0.12 0.22 0.37');
      drawText(MARGIN_X + 380, y - 9, `INTEGRITY: ${integrityText}`, 'F2', 8, '0.12 0.22 0.37');
      drawText(MARGIN_X + 10, y - 24, `GENESIS ANCHOR: ${genesisHash.slice(0, 32)}...`, 'F3', 7.2, '0.32 0.38 0.48');
      drawText(MARGIN_X + 380, y - 24, `CHAIN HEAD: ${headHash.slice(0, 32)}...`, 'F3', 7.2, '0.32 0.38 0.48');
      y -= 48;
    }

    // Table header row
    drawRect(MARGIN_X, y - 16, TABLE_W, 18, '0.12 0.23 0.37');
    for (const col of cols) {
      drawText(col.x, y - 10, col.label, 'F2', 6.8, '1 1 1');
    }
    y -= 20;
  };

  startPage(true);

  ordered.forEach((ev, idx) => {
    const summaryLines = wrapText(ev.summary, 42);
    const rowH = Math.max(18, summaryLines.length * 9 + 7);
    if (y - rowH < 44) {
      pages.push(commands.join('\n'));
      startPage(false);
    }

    if (idx % 2 === 1) {
      drawRect(MARGIN_X, y - rowH + 2, TABLE_W, rowH, '0.97 0.98 1.00');
    }

    const link = resolveChainLink(ordered, idx);
    const textY = y - 8;
    drawText(cols[0].x, textY, String(ev.id), 'F3', 6.8, '0.40 0.45 0.55');
    drawText(cols[1].x, textY, ev.createdAt.slice(0, 19).replace('T', ' '), 'F3', 6.6);
    drawText(cols[2].x, textY, ev.actor.slice(0, 15), 'F3', 6.6);
    drawText(cols[3].x, textY, ev.eventType.slice(0, 21), 'F2', 6.5);
    drawText(cols[4].x, textY, ev.framework.slice(0, 16), 'F1', 6.6, '0.28 0.35 0.45');
    summaryLines.forEach((line, lIdx) => {
      drawText(cols[5].x, textY - lIdx * 9, line, 'F1', 6.7);
    });
    drawText(
      cols[6].x,
      textY,
      `${ev.previousHash.slice(0, 10)}..${ev.previousHash.slice(-4)}`,
      'F3',
      6.4,
      link === 'MISMATCH' ? '0.78 0.12 0.12' : '0.32 0.38 0.48',
    );
    drawText(
      cols[7].x,
      textY,
      `${ev.eventHash.slice(0, 10)}..${ev.eventHash.slice(-4)}`,
      'F3',
      6.4,
      '0.04 0.48 0.34',
    );

    drawLine(MARGIN_X, y - rowH + 2, MARGIN_X + TABLE_W, y - rowH + 2, '0.88 0.90 0.94', 0.4);
    y -= rowH;
  });

  if (ordered.length === 0) {
    drawText(MARGIN_X + 10, y - 16, 'No audit events matched the selected compliance framework filter.', 'F1', 9, '0.45 0.50 0.58');
  }

  pages.push(commands.join('\n'));

  // Add footer with total page count
  const totalPages = pages.length;
  const finalizedStreams = pages.map((content, idx) => {
    const footer = [
      `0.82 0.85 0.90 RG 0.5 w ${MARGIN_X} 28 m ${PAGE_W - MARGIN_X} 28 l S`,
      `BT /F1 7 Tf 0.42 0.47 0.56 rg ${MARGIN_X} 16 Td (${pdfSafe('Tamper-evident SHA-256 WORM audit evidence - Bank PAM Governance Platform')}) Tj ET`,
      `BT /F3 7 Tf 0.42 0.47 0.56 rg ${PAGE_W - MARGIN_X - 58} 16 Td (${pdfSafe(`Page ${idx + 1} of ${totalPages}`)}) Tj ET`,
    ].join('\n');
    return `${content}\n${footer}`;
  });

  // Assemble PDF 1.4 object table with accurate byte offsets
  const objects: string[] = [];
  objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  // Placeholder for Pages (2)
  objects.push('');
  // Fonts: F1=Helvetica, F2=Helvetica-Bold, F3=Courier
  objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');
  objects.push('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n');
  objects.push('5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n');

  const pageRefs: string[] = [];
  let nextObjId = 6;
  for (const stream of finalizedStreams) {
    const contentObjId = nextObjId++;
    const pageObjId = nextObjId++;
    pageRefs.push(`${pageObjId} 0 R`);
    objects.push(
      `${contentObjId} 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}\nendstream\nendobj\n`,
    );
    objects.push(
      `${pageObjId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentObjId} 0 R >>\nendobj\n`,
    );
  }
  objects[1] = `2 0 obj\n<< /Type /Pages /Kids [${pageRefs.join(' ')}] /Count ${pageRefs.length} >>\nendobj\n`;

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${offsets.length}\n`;
  pdf += '0000000000 65535 f \n';
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF`;

  const blob = new Blob([pdf], { type: 'application/pdf' });
  triggerDownload(
    blob,
    `bank-pam-audit-chain-${frameworkLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${dateStamp()}.pdf`,
  );
}

function makeXmlRow(cells: Array<{ value: string | number; style?: string; type?: 'String' | 'Number' }>): string {
  const inner = cells
    .map((c) => {
      const t = c.type ?? (typeof c.value === 'number' ? 'Number' : 'String');
      const s = c.style ? ` ss:StyleID="${c.style}"` : '';
      return `<Cell${s}><Data ss:Type="${t}">${xmlEscape(c.value)}</Data></Cell>`;
    })
    .join('');
  return `<Row>${inner}</Row>`;
}

/**
 * Generates a formatted multi-sheet Excel SpreadsheetML (.xls) workbook
 * with executive summary, audit ledger, assets, JIT grants, and vault posture.
 */
export function downloadComplianceExcel({
  frameworkLabel,
  events,
  assets,
  requests,
  vaultItems,
  chainValid,
}: {
  frameworkLabel: string;
  events: AuditEvent[];
  assets: Asset[];
  requests: RequestRecord[];
  vaultItems: VaultItem[];
  chainValid: boolean | null;
}): void {
  const compliantVault = vaultItems.filter((v) => v.rotationStatus === 'Compliant').length;
  const criticalAssets = assets.filter((a) => a.criticality === 'CRITICAL').length;
  const pendingJit = requests.filter((r) => r.status === 'PENDING').length;

  const summarySheet = `
  <Worksheet ss:Name="Executive Summary">
    <Table>
      <Column ss:Width="240"/>
      <Column ss:Width="260"/>
      ${makeXmlRow([{ value: 'Bank PAM Compliance Report', style: 'Title' }, { value: frameworkLabel, style: 'Title' }])}
      ${makeXmlRow([{ value: 'Generated (UTC)', style: 'Header' }, { value: new Date().toISOString(), style: 'Body' }])}
      ${makeXmlRow([{ value: 'Hash Chain Integrity', style: 'Header' }, { value: chainValid === null ? 'Not Yet Verified' : chainValid ? 'VERIFIED INTACT' : 'INTEGRITY MISMATCH', style: chainValid ? 'Good' : 'Warn' }])}
      ${makeXmlRow([{ value: 'Total Audit Events (Filtered)', style: 'Header' }, { value: events.length, style: 'Num' }])}
      ${makeXmlRow([{ value: 'Registered Banking Assets', style: 'Header' }, { value: assets.length, style: 'Num' }])}
      ${makeXmlRow([{ value: 'Critical Tier Assets', style: 'Header' }, { value: criticalAssets, style: 'Num' }])}
      ${makeXmlRow([{ value: 'Vault Rotation Compliance', style: 'Header' }, { value: `${compliantVault} / ${vaultItems.length}`, style: 'Body' }])}
      ${makeXmlRow([{ value: 'Pending JIT Approvals', style: 'Header' }, { value: pendingJit, style: 'Num' }])}
    </Table>
  </Worksheet>`;

  const auditRows = [
    makeXmlRow([
      { value: 'ID', style: 'Header' },
      { value: 'Timestamp', style: 'Header' },
      { value: 'Actor', style: 'Header' },
      { value: 'Event Type', style: 'Header' },
      { value: 'Resource', style: 'Header' },
      { value: 'Framework', style: 'Header' },
      { value: 'Summary', style: 'Header' },
      { value: 'SHA-256 Event Hash', style: 'Header' },
    ]),
    ...events.map((e) =>
      makeXmlRow([
        { value: e.id, style: 'Num' },
        { value: e.createdAt, style: 'Body' },
        { value: e.actor, style: 'Body' },
        { value: e.eventType, style: 'Body' },
        { value: `${e.resourceType}:${e.resourceId}`, style: 'Body' },
        { value: e.framework, style: 'Body' },
        { value: e.summary, style: 'Body' },
        { value: e.eventHash, style: 'Mono' },
      ]),
    ),
  ].join('\n');

  const auditSheet = `
  <Worksheet ss:Name="Audit Ledger">
    <Table>
      <Column ss:Width="45"/>
      <Column ss:Width="150"/>
      <Column ss:Width="120"/>
      <Column ss:Width="150"/>
      <Column ss:Width="150"/>
      <Column ss:Width="120"/>
      <Column ss:Width="320"/>
      <Column ss:Width="260"/>
      ${auditRows}
    </Table>
  </Worksheet>`;

  const assetRows = [
    makeXmlRow([
      { value: 'Name', style: 'Header' },
      { value: 'Hostname', style: 'Header' },
      { value: 'IP', style: 'Header' },
      { value: 'Category', style: 'Header' },
      { value: 'Env', style: 'Header' },
      { value: 'Criticality', style: 'Header' },
      { value: 'Compliance', style: 'Header' },
    ]),
    ...assets.map((a) =>
      makeXmlRow([
        { value: a.name, style: 'Body' },
        { value: a.hostname, style: 'Mono' },
        { value: a.ip, style: 'Mono' },
        { value: a.category, style: 'Body' },
        { value: a.environment, style: 'Body' },
        { value: a.criticality, style: a.criticality === 'CRITICAL' ? 'Warn' : 'Body' },
        { value: a.compliance, style: a.compliance === 'Compliant' ? 'Good' : 'Warn' },
      ]),
    ),
  ].join('\n');

  const assetsSheet = `
  <Worksheet ss:Name="Asset Compliance">
    <Table>
      <Column ss:Width="180"/>
      <Column ss:Width="190"/>
      <Column ss:Width="105"/>
      <Column ss:Width="120"/>
      <Column ss:Width="70"/>
      <Column ss:Width="90"/>
      <Column ss:Width="105"/>
      ${assetRows}
    </Table>
  </Worksheet>`;

  const jitRows = [
    makeXmlRow([
      { value: 'Ticket', style: 'Header' },
      { value: 'Asset', style: 'Header' },
      { value: 'Requester', style: 'Header' },
      { value: 'Level', style: 'Header' },
      { value: 'Window (m)', style: 'Header' },
      { value: 'Status', style: 'Header' },
      { value: 'Approval Chain', style: 'Header' },
    ]),
    ...requests.map((r) =>
      makeXmlRow([
        { value: r.ticketReference, style: 'Mono' },
        { value: r.assetName, style: 'Body' },
        { value: r.requester, style: 'Body' },
        { value: r.accessLevel, style: 'Body' },
        { value: r.requestedMinutes, style: 'Num' },
        { value: r.status, style: r.status === 'APPROVED' ? 'Good' : r.status === 'REJECTED' ? 'Warn' : 'Body' },
        { value: r.approvalChain, style: 'Body' },
      ]),
    ),
  ].join('\n');

  const jitSheet = `
  <Worksheet ss:Name="JIT Grants">
    <Table>
      <Column ss:Width="120"/>
      <Column ss:Width="180"/>
      <Column ss:Width="120"/>
      <Column ss:Width="120"/>
      <Column ss:Width="80"/>
      <Column ss:Width="95"/>
      <Column ss:Width="200"/>
      ${jitRows}
    </Table>
  </Worksheet>`;

  const vaultRows = [
    makeXmlRow([
      { value: 'Vault', style: 'Header' },
      { value: 'Account', style: 'Header' },
      { value: 'Target Host', style: 'Header' },
      { value: 'Type', style: 'Header' },
      { value: 'Policy', style: 'Header' },
      { value: 'Rotation', style: 'Header' },
      { value: 'Exposure Risk', style: 'Header' },
    ]),
    ...vaultItems.map((v) =>
      makeXmlRow([
        { value: v.vaultName, style: 'Body' },
        { value: v.accountName, style: 'Mono' },
        { value: v.targetHost, style: 'Mono' },
        { value: v.credentialType, style: 'Body' },
        { value: v.rotationPolicy, style: 'Body' },
        { value: v.rotationStatus, style: v.rotationStatus === 'Compliant' ? 'Good' : 'Warn' },
        { value: v.exposureDetected ? 'DETECTED' : 'Clear', style: v.exposureDetected ? 'Warn' : 'Good' },
      ]),
    ),
  ].join('\n');

  const vaultSheet = `
  <Worksheet ss:Name="Vault Posture">
    <Table>
      <Column ss:Width="115"/>
      <Column ss:Width="145"/>
      <Column ss:Width="190"/>
      <Column ss:Width="110"/>
      <Column ss:Width="140"/>
      <Column ss:Width="100"/>
      <Column ss:Width="100"/>
      ${vaultRows}
    </Table>
  </Worksheet>`;

  const xml = `<?xml version="1.0"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
  xmlns:o="urn:schemas-microsoft-com:office:office"
  xmlns:x="urn:schemas-microsoft-com:office:excel"
  xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
  <Styles>
    <Style ss:ID="Default" ss:Name="Normal"><Font ss:FontName="Calibri" ss:Size="10"/></Style>
    <Style ss:ID="Title"><Font ss:FontName="Calibri" ss:Size="14" ss:Bold="1" ss:Color="#FFFFFF"/><Interior ss:Color="#0F172A" ss:Pattern="Solid"/></Style>
    <Style ss:ID="Header"><Font ss:FontName="Calibri" ss:Size="10" ss:Bold="1" ss:Color="#FFFFFF"/><Interior ss:Color="#1E3A5F" ss:Pattern="Solid"/></Style>
    <Style ss:ID="Body"><Alignment ss:Vertical="Center" ss:WrapText="1"/></Style>
    <Style ss:ID="Mono"><Font ss:FontName="Consolas" ss:Size="9"/><Alignment ss:Vertical="Center"/></Style>
    <Style ss:ID="Num"><Alignment ss:Horizontal="Right" ss:Vertical="Center"/></Style>
    <Style ss:ID="Good"><Font ss:Color="#047857" ss:Bold="1"/><Interior ss:Color="#ECFDF5" ss:Pattern="Solid"/></Style>
    <Style ss:ID="Warn"><Font ss:Color="#B91C1C" ss:Bold="1"/><Interior ss:Color="#FEF2F2" ss:Pattern="Solid"/></Style>
  </Styles>
  ${summarySheet}
  ${auditSheet}
  ${assetsSheet}
  ${jitSheet}
  ${vaultSheet}
</Workbook>`;

  const blob = new Blob([xml], { type: 'application/vnd.ms-excel;charset=utf-8;' });
  triggerDownload(
    blob,
    `bank-pam-compliance-${frameworkLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${dateStamp()}.xls`,
  );
}

function dateStamp(): string {
  return new Date().toISOString().slice(0, 10);
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}
