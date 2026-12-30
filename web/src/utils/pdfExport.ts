import { jsPDF } from 'jspdf';
import { ChallengeWriteup } from '../types';
import { normalizeInlineText } from '../components/RichText';

export function exportChallengeMarkdown(challenge: ChallengeWriteup): void {
  const blob = new Blob([challenge.markdown], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${challenge.slug}.md`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

const GLYPH_MAP: Record<string, string> = {
  '\u2261': '==',
  '\u2260': '!=',
  '\u2264': '<=',
  '\u2265': '>=',
  '\u2248': '~=',
  '\u2192': '->',
  '\u21d2': '=>',
  '\u2190': '<-',
  '\u2194': '<->',
  '\u00d7': 'x',
  '\u00b7': '-',
  '\u2022': '-',
  '\u2208': 'in',
  '\u2200': 'forall',
  '\u2203': 'exists',
  '\u2211': 'sum',
  '\u2295': ' XOR ',
  '\u2228': ' OR ',
  '\u2227': ' AND ',
  '\u2212': '-',
  '\u2013': '-',
  '\u2014': ' - ',
  '\u2026': '...',
  '\u2018': "'",
  '\u2019': "'",
  '\u201c': '"',
  '\u201d': '"',
  '\u00a0': ' ',
  '\u03b1': 'alpha',
  '\u03b2': 'beta',
  '\u03b3': 'gamma',
  '\u03bb': 'lambda',
  '\u03c0': 'pi',
  '\u03c4': 'tau',
  '\u03a9': 'Omega',
  '\u00b2': '^2',
  '\u00b3': '^3',
  '\u2080': '0',
  '\u2081': '1',
  '\u2082': '2',
  '\u2083': '3',
  '\u00b1': '+/-',
  '\u221e': 'inf',
  '\u221a': 'sqrt',
  '\u2713': '[OK]',
  '\u2714': '[OK]',
  '\u2717': '[X]',
  '\u2718': '[X]',
  '\u00f6': 'o',
  '\u00b5': 'u',
  '\ud83c': '',
  '\udfae': '',
};

function toPdfSafeAscii(text: string): string {
  let out = normalizeInlineText(text || '')
    .replace(/[\u200b-\u200f\ufeff]/g, '')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1');
  let res = '';
  for (const ch of out) {
    const code = ch.charCodeAt(0);
    if (code <= 127) {
      res += ch;
    } else if (GLYPH_MAP[ch] !== undefined) {
      res += GLYPH_MAP[ch];
    } else if (code >= 0x2500 && code <= 0x257f) {
      res += '-';
    } else {
      res += ' ';
    }
  }
  return res.replace(/[ \t]{2,}/g, ' ');
}

function cleanPdfProse(text: string): string {
  return toPdfSafeAscii(text);
}

function toPdfSafeCode(text: string): string {
  let res = '';
  for (const ch of (text || '').replace(/[\u200b-\u200f\ufeff]/g, '')) {
    const code = ch.charCodeAt(0);
    if (code <= 127) {
      res += ch;
    } else if (GLYPH_MAP[ch] !== undefined) {
      res += GLYPH_MAP[ch];
    } else {
      res += ' ';
    }
  }
  return res;
}

interface LoadedImg {
  dataUrl: string;
  w: number;
  h: number;
  fmt: 'PNG' | 'JPEG';
}

const imgCache = new Map<string, LoadedImg | null>();

async function loadImage(src: string): Promise<LoadedImg | null> {
  if (imgCache.has(src)) return imgCache.get(src)!;
  try {
    const resp = await fetch(src);
    if (!resp.ok) {
      imgCache.set(src, null);
      return null;
    }
    const blob = await resp.blob();
    const dataUrl = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(blob);
    });
    const dims = await new Promise<{ w: number; h: number }>((resolve) => {
      const img = new Image();
      img.onload = () => resolve({ w: img.naturalWidth || 800, h: img.naturalHeight || 450 });
      img.onerror = () => resolve({ w: 800, h: 450 });
      img.src = dataUrl;
    });
    const fmt: 'PNG' | 'JPEG' = blob.type.includes('jpeg') || blob.type.includes('jpg') ? 'JPEG' : 'PNG';
    const result: LoadedImg = { dataUrl, w: dims.w, h: dims.h, fmt };
    imgCache.set(src, result);
    return result;
  } catch {
    imgCache.set(src, null);
    return null;
  }
}

function drawCompassRose(
  doc: jsPDF,
  cx: number,
  cy: number,
  r: number,
  inkLight: [number, number, number],
  inkDark: [number, number, number],
  showLabels = true
): void {
  // Concentric degree rings
  doc.setDrawColor(...inkLight);
  doc.setLineWidth(0.35);
  doc.circle(cx, cy, r);
  doc.setLineWidth(0.2);
  doc.circle(cx, cy, r * 0.88);
  doc.circle(cx, cy, r * 0.62);

  // 36 subtle degree tick marks around outer ring
  for (let i = 0; i < 36; i++) {
    const ang = (i * Math.PI) / 18;
    const inner = i % 3 === 0 ? r * 0.88 : r * 0.93;
    doc.setLineWidth(i % 9 === 0 ? 0.4 : 0.16);
    doc.line(
      cx + Math.cos(ang) * inner,
      cy + Math.sin(ang) * inner,
      cx + Math.cos(ang) * r,
      cy + Math.sin(ang) * r
    );
  }

  // Secondary intercardinal 4-point star (NE, SE, SW, NW)
  for (let i = 0; i < 4; i++) {
    const ang = Math.PI / 4 + (i * Math.PI) / 2;
    const tip = r * 0.72;
    const side = r * 0.13;
    const tx = cx + Math.cos(ang) * tip;
    const ty = cy + Math.sin(ang) * tip;
    const lx = cx + Math.cos(ang + Math.PI / 2) * side;
    const ly = cy + Math.sin(ang + Math.PI / 2) * side;
    const rx = cx + Math.cos(ang - Math.PI / 2) * side;
    const ry = cy + Math.sin(ang - Math.PI / 2) * side;
    doc.setFillColor(...inkLight);
    doc.triangle(cx, cy, tx, ty, lx, ly, 'F');
    doc.setDrawColor(...inkDark);
    doc.setLineWidth(0.18);
    doc.triangle(cx, cy, tx, ty, rx, ry, 'S');
  }

  // Primary cardinal 4-point star (N, E, S, W)
  for (let i = 0; i < 4; i++) {
    const ang = (i * Math.PI) / 2 - Math.PI / 2;
    const tip = r * 0.96;
    const side = r * 0.16;
    const tx = cx + Math.cos(ang) * tip;
    const ty = cy + Math.sin(ang) * tip;
    const lx = cx + Math.cos(ang + Math.PI / 2) * side;
    const ly = cy + Math.sin(ang + Math.PI / 2) * side;
    const rx = cx + Math.cos(ang - Math.PI / 2) * side;
    const ry = cy + Math.sin(ang - Math.PI / 2) * side;
    doc.setFillColor(...inkDark);
    doc.triangle(cx, cy, tx, ty, lx, ly, 'F');
    doc.setFillColor(...inkLight);
    doc.triangle(cx, cy, tx, ty, rx, ry, 'F');
  }

  // Center brass pivot
  doc.setFillColor(...inkDark);
  doc.circle(cx, cy, r * 0.08, 'F');
  doc.setFillColor(229, 206, 164);
  doc.circle(cx, cy, r * 0.035, 'F');

  if (showLabels) {
    doc.setFont('times', 'bold');
    doc.setFontSize(Math.max(7, r * 0.2));
    doc.setTextColor(...inkDark);
    doc.text('N', cx, cy - r - 2.2, { align: 'center' });
    doc.text('S', cx, cy + r + 4.4, { align: 'center' });
    doc.text('E', cx + r + 3.2, cy + 1.2, { align: 'center' });
    doc.text('W', cx - r - 3.6, cy + 1.2, { align: 'center' });
  }
}

function paintParchmentPage(doc: jsPDF, pageNum?: number): void {
  const w = doc.internal.pageSize.getWidth();
  const h = doc.internal.pageSize.getHeight();

  // Deeper vintage aged parchment outer wash
  doc.setFillColor(199, 165, 112);
  doc.rect(0, 0, w, h, 'F');

  // Tea-stained edge vignette layering
  doc.setFillColor(212, 182, 132);
  doc.roundedRect(2.5, 2.5, w - 5, h - 5, 2, 2, 'F');
  doc.setFillColor(222, 196, 150);
  doc.roundedRect(5.5, 5.5, w - 11, h - 11, 1.5, 1.5, 'F');

  // Seamless single-column aged vellum sheet (NO center vertical seam/gap!)
  doc.setFillColor(231, 209, 168);
  doc.rect(9, 9, w - 18, h - 18, 'F');

  // Subtle deterministic paper fiber speckles (very light sepia)
  doc.setFillColor(196, 168, 122);
  for (let i = 0; i < 65; i++) {
    const sx = 12 + ((i * 37 + (pageNum ?? 0) * 19) % Math.floor(w - 24));
    const sy = 12 + ((i * 53 + (pageNum ?? 0) * 29) % Math.floor(h - 24));
    doc.circle(sx, sy, (i % 3 === 0 ? 0.45 : 0.25), 'F');
  }

  // Crisp low-contrast cartographic compass rose watermark centered behind text
  drawCompassRose(doc, w / 2, h / 2, 38, [212, 188, 146], [202, 174, 128], true);

  // Double-line dark umber / antique brass cartographic frame
  doc.setDrawColor(74, 46, 26);
  doc.setLineWidth(0.95);
  doc.rect(9, 9, w - 18, h - 18);

  doc.setDrawColor(140, 101, 44);
  doc.setLineWidth(0.4);
  doc.rect(11.6, 11.6, w - 23.2, h - 23.2);

  // Corner filigree ornaments (double-nested squares)
  const corners = [
    [11.6, 11.6],
    [w - 11.6, 11.6],
    [11.6, h - 11.6],
    [w - 11.6, h - 11.6],
  ];
  for (const [cx, cy] of corners) {
    doc.setFillColor(74, 46, 26);
    doc.rect(cx - 1.5, cy - 1.5, 3, 3, 'F');
    doc.setFillColor(198, 155, 72);
    doc.rect(cx - 0.65, cy - 0.65, 1.3, 1.3, 'F');
  }

  if (pageNum !== undefined) {
    // Crisp running top-right signature header on every content page
    doc.setFont('courier', 'bold');
    doc.setFontSize(8.2);
    doc.setTextColor(90, 57, 33);
    doc.text('by{NotSoSad}', w - 15.5, 16.5, { align: 'right' });

    doc.setFont('times', 'italic');
    doc.setFontSize(8.5);
    doc.setTextColor(92, 62, 34);
    doc.text(`Team NotSoSad  -  Bypass CTF 2026-27  -  Page ${pageNum}`, w / 2, h - 13.5, { align: 'center' });
  }
}

async function renderChallengeToDoc(
  doc: jsPDF,
  ch: ChallengeWriteup,
  startOnNewPage: boolean,
  pageCounter: { n: number },
  embedImages: boolean
): Promise<void> {
  if (startOnNewPage) {
    doc.addPage();
    pageCounter.n += 1;
    paintParchmentPage(doc, pageCounter.n);
  } else {
    paintParchmentPage(doc, pageCounter.n);
  }

  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const margin = 17;
  const maxW = pageW - margin * 2;
  let y = 23.5;

  const newPage = () => {
    doc.addPage();
    pageCounter.n += 1;
    paintParchmentPage(doc, pageCounter.n);
    y = 23.5;
  };

  const ensureSpace = (needed: number) => {
    if (y + needed > pageH - 18.5) {
      newPage();
    }
  };

  const writeWrapped = (
    text: string,
    fontSize: number,
    style: 'normal' | 'bold' | 'italic' = 'normal',
    color: [number, number, number] = [51, 32, 20],
    mono = false
  ) => {
    const prepared = mono ? toPdfSafeCode(text || '') : cleanPdfProse(text || '');
    doc.setFont(mono ? 'courier' : 'times', style);
    doc.setFontSize(fontSize);
    doc.setTextColor(...color);
    const lines = doc.splitTextToSize(prepared, maxW) as string[];
    const lineH = fontSize * 0.44 + 1.2;
    for (const line of lines) {
      ensureSpace(lineH);
      doc.text(line, margin, y);
      y += lineH;
    }
    y += 1.6;
  };

  const writeSectionHeading = (title: string) => {
    ensureSpace(12);
    y += 2;
    doc.setFont('times', 'bold');
    doc.setFontSize(11.5);
    doc.setTextColor(43, 24, 14);
    doc.text(title.toUpperCase(), margin, y);
    y += 1.6;
    doc.setDrawColor(154, 116, 56);
    doc.setLineWidth(0.45);
    doc.line(margin, y, pageW - margin, y);
    y += 4.5;
  };

  const writeCodeBox = (label: string, content: string) => {
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.6);
    const innerW = maxW - 7;
    const rawLines = toPdfSafeCode(content || '').split('\n');
    const wrapped: string[] = [];
    for (const rl of rawLines) {
      const part = doc.splitTextToSize(rl || ' ', innerW) as string[];
      wrapped.push(...part);
    }
    const lineH = 3.55;
    let idx = 0;

    while (idx < wrapped.length) {
      const remainingH = pageH - 18.5 - y;
      const maxFit = Math.floor((remainingH - 9) / lineH);
      // If fewer than 6 lines fit on current page, move to next page cleanly
      if (maxFit < 6 && idx < wrapped.length) {
        newPage();
        continue;
      }
      const take = Math.min(wrapped.length - idx, Math.max(6, maxFit));
      const slice = wrapped.slice(idx, idx + take);
      const boxH = slice.length * lineH + 8.5;

      // Aged dark-espresso code box
      doc.setFillColor(35, 22, 15);
      doc.setDrawColor(154, 116, 56);
      doc.setLineWidth(0.4);
      doc.roundedRect(margin, y, maxW, boxH, 1.5, 1.5, 'FD');

      // Label bar
      doc.setFont('times', 'bold');
      doc.setFontSize(7.8);
      doc.setTextColor(214, 180, 114);
      doc.text(idx === 0 ? label : `${label} (cont.)`, margin + 3.5, y + 4.2);

      // Cream monospace code text
      doc.setFont('courier', 'normal');
      doc.setFontSize(7.6);
      doc.setTextColor(243, 228, 195);
      let cy = y + 8.0;
      for (const ln of slice) {
        doc.text(ln, margin + 3.5, cy);
        cy += lineH;
      }
      y += boxH + 3.2;
      idx += take;
    }
  };

  // Header metadata
  doc.setDrawColor(154, 116, 56);
  doc.setLineWidth(0.7);
  doc.line(margin, y - 3, pageW - margin, y - 3);

  writeWrapped(`${ch.category.toUpperCase()}  -  ${ch.points} PTS`, 8.5, 'bold', [107, 68, 35]);
  writeWrapped(ch.title, 19, 'bold', [43, 24, 14]);

  // Challenge Description
  writeSectionHeading('Challenge Description');
  writeWrapped(ch.description, 10.2, 'italic', [62, 39, 24]);

  // Standardized File: line with clickable hyperlink
  ensureSpace(8);
  doc.setFont('times', 'bold');
  doc.setFontSize(10);
  doc.setTextColor(43, 24, 14);
  doc.text('File: ', margin, y);
  const labelW = doc.getTextWidth('File: ');
  if (ch.artifactUrl) {
    doc.setFont('times', 'bold');
    doc.setTextColor(45, 92, 88);
    const linkLabel = 'Download / View Artifact';
    doc.textWithLink(linkLabel, margin + labelW, y, { url: ch.artifactUrl });
    const linkW = doc.getTextWidth(linkLabel);
    doc.setDrawColor(45, 92, 88);
    doc.setLineWidth(0.25);
    doc.line(margin + labelW, y + 0.8, margin + labelW + linkW, y + 0.8);
  } else if (ch.noArtifact) {
    doc.setFont('times', 'italic');
    doc.setTextColor(92, 70, 50);
    doc.text('Event-homepage web asset (no standalone download)', margin + labelW, y);
  } else {
    doc.setFont('times', 'normal');
    doc.setTextColor(108, 85, 64);
    doc.text('Artifact required', margin + labelW, y);
  }
  y += 6;

  // Triage & Core Vulnerability Summary
  writeSectionHeading('Triage & Core Vulnerability Summary');
  writeWrapped(ch.overview, 10);
  if (ch.mechanism) {
    writeWrapped(`Core Mechanism: ${ch.mechanism}`, 9.8);
  }

  // Chronological Steps
  if (ch.steps.length > 0) {
    writeSectionHeading('Chronological Investigation & Execution');
    for (let idx = 0; idx < ch.steps.length; idx++) {
      const step = ch.steps[idx];
      ensureSpace(14);
      writeWrapped(`Step ${idx + 1}: ${step.title}`, 10.5, 'bold', [43, 24, 14]);
      if (step.explanation) {
        writeWrapped(step.explanation, 9.8);
      }
      if (step.script) {
        writeCodeBox(
          step.script.filename ? `Script: ${step.script.filename}` : 'Command',
          step.script.content
        );
      }
      if (embedImages && step.screenshots && step.screenshots.length > 0) {
        for (const shot of step.screenshots) {
          const loaded = await loadImage(shot.src);
          if (loaded) {
            const availH = pageH - 18.5 - y - 10;
            // Scale smoothly to fit remaining space if at least 52mm tall, else start fresh page
            let frameMaxH = 82;
            if (availH < frameMaxH && availH >= 52) {
              frameMaxH = availH;
            } else if (availH < 52) {
              newPage();
            }
            const frameMaxW = maxW;
            const ratio = Math.min(frameMaxW / loaded.w, frameMaxH / loaded.h);
            const drawW = loaded.w * ratio;
            const drawH = loaded.h * ratio;
            const boxH = drawH + 9;
            const imgX = margin + (maxW - drawW) / 2;

            doc.setFillColor(232, 214, 178);
            doc.setDrawColor(116, 83, 27);
            doc.setLineWidth(0.5);
            doc.roundedRect(margin, y, maxW, boxH, 1.5, 1.5, 'FD');

            doc.addImage(loaded.dataUrl, loaded.fmt, imgX, y + 2, drawW, drawH);

            doc.setFont('times', 'italic');
            doc.setFontSize(8.5);
            doc.setTextColor(76, 57, 40);
            doc.text(cleanPdfProse(shot.caption), pageW / 2, y + drawH + 6.5, { align: 'center' });
            y += boxH + 3.2;
          }
        }
      }
    }
  }

  // Verified Flag Banner (dark mahogany / wax-seal style)
  writeSectionHeading('Verified Flag');
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  const flagLines = doc.splitTextToSize(ch.flag, maxW - 8) as string[];
  const flagBoxH = flagLines.length * 4.8 + 7;
  ensureSpace(flagBoxH + 4);
  doc.setFillColor(92, 29, 22);
  doc.setDrawColor(198, 155, 72);
  doc.setLineWidth(0.6);
  doc.roundedRect(margin, y, maxW, flagBoxH, 1.5, 1.5, 'FD');
  doc.setTextColor(250, 240, 218);
  let fy = y + 5.6;
  for (const fl of flagLines) {
    doc.text(fl, margin + 4, fy);
    fy += 4.8;
  }
  y += flagBoxH + 4;

  // Takeaway
  writeSectionHeading('Takeaway');
  writeWrapped(ch.takeaway, 9.8);
}

export async function exportChallengePdf(challenge: ChallengeWriteup): Promise<void> {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  await renderChallengeToDoc(doc, challenge, false, { n: 1 }, true);
  doc.save(`${challenge.slug}.pdf`);
}

export async function exportCompletePdf(
  challenges: ChallengeWriteup[],
  meta: { teamName: string; event: string; rank: number; hintPenalty: number }
): Promise<void> {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const rawPoints = challenges.reduce((acc, c) => acc + c.points, 0);
  const netPoints = rawPoints - meta.hintPenalty;

  // === COVER PAGE ===
  paintParchmentPage(doc);
  drawCompassRose(doc, pageW / 2, 108, 28, [168, 126, 52], [116, 46, 30], true);

  doc.setFont('times', 'bold');
  doc.setFontSize(13);
  doc.setTextColor(107, 68, 35);
  doc.text('BYPASS CTF 2026-27  -  EXPEDITION LOG', pageW / 2, 48, { align: 'center' });

  doc.setFontSize(34);
  doc.setTextColor(43, 24, 14);
  doc.text(`TEAM ${meta.teamName.toUpperCase()}`, pageW / 2, 64, { align: 'center' });

  doc.setDrawColor(154, 116, 56);
  doc.setLineWidth(0.7);
  doc.line(42, 71, pageW - 42, 71);

  doc.setFont('times', 'italic');
  doc.setFontSize(12);
  doc.setTextColor(76, 57, 40);
  doc.text('Complete Technical Writeup Archive', pageW / 2, 158, { align: 'center' });

  doc.setFont('times', 'bold');
  doc.setFontSize(12.5);
  doc.setTextColor(43, 24, 14);
  doc.text(`Unique Challenges Solved: ${challenges.length}`, pageW / 2, 178, { align: 'center' });
  doc.text(
    `Total Score: ${netPoints.toLocaleString()} pts (${rawPoints.toLocaleString()} gross - ${meta.hintPenalty} hint)`,
    pageW / 2,
    188,
    { align: 'center' }
  );
  doc.text(`Final Rank: #${meta.rank}`, pageW / 2, 198, { align: 'center' });

  doc.setFont('times', 'normal');
  doc.setFontSize(10.5);
  doc.setTextColor(90, 57, 33);
  doc.text('Team Members: Ammar {ammarcraft}  -  Gulshan {walker07}', pageW / 2, 224, { align: 'center' });
  doc.text('GHRCEM Pune  -  B.Tech IT (Minor in Cybersecurity)', pageW / 2, 232, { align: 'center' });

  // === CATEGORY TABLE OF CONTENTS ===
  doc.addPage();
  const pageCounter = { n: 2 };
  paintParchmentPage(doc, pageCounter.n);

  doc.setFont('times', 'bold');
  doc.setFontSize(20);
  doc.setTextColor(43, 24, 14);
  doc.text('TABLE OF CONTENTS', pageW / 2, 32, { align: 'center' });
  doc.setDrawColor(154, 116, 56);
  doc.setLineWidth(0.5);
  doc.line(25, 36, pageW - 25, 36);

  const byCat = new Map<string, { count: number; pts: number }>();
  for (const c of challenges) {
    const cur = byCat.get(c.category) ?? { count: 0, pts: 0 };
    cur.count += 1;
    cur.pts += c.points;
    byCat.set(c.category, cur);
  }

  let ty = 52;
  doc.setFontSize(12);
  for (const [cat, stats] of byCat.entries()) {
    doc.setFont('times', 'bold');
    doc.setTextColor(43, 24, 14);
    doc.text(cat, 26, ty);
    doc.setFont('times', 'normal');
    doc.setTextColor(90, 57, 33);
    doc.text(`${stats.count} challenges  -  ${stats.pts.toLocaleString()} pts`, pageW - 26, ty, { align: 'right' });
    doc.setDrawColor(186, 158, 112);
    doc.setLineWidth(0.2);
    doc.line(26, ty + 3, pageW - 26, ty + 3);
    ty += 12;
  }

  doc.setFont('times', 'bold');
  doc.setFontSize(13);
  doc.setTextColor(92, 29, 22);
  doc.text(`Total: ${challenges.length} Challenges  -  ${netPoints.toLocaleString()} pts (after -${meta.hintPenalty} hint)`, pageW / 2, ty + 14, { align: 'center' });

  // Render all 73 challenges with embedded parchment theme & real screenshots
  for (const ch of challenges) {
    await renderChallengeToDoc(doc, ch, true, pageCounter, true);
  }

  doc.save('NotSoSad_BypassCTF_Complete_Writeup.pdf');
}
