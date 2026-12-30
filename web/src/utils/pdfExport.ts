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

function cleanPdfProse(text: string): string {
  return normalizeInlineText(text || '')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1');
}

function renderChallengeToDoc(doc: jsPDF, ch: ChallengeWriteup, startOnNewPage: boolean): void {
  if (startOnNewPage) {
    doc.addPage();
  }
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const margin = 16;
  const maxW = pageW - margin * 2;
  let y = 18;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageH - 16) {
      doc.addPage();
      y = 18;
    }
  };

  const writeWrapped = (
    text: string,
    fontSize: number,
    style: 'normal' | 'bold' = 'normal',
    color: [number, number, number] = [34, 23, 15],
    mono = false
  ) => {
    const prepared = mono ? text || '' : cleanPdfProse(text || '');
    doc.setFont(mono ? 'courier' : 'times', style);
    doc.setFontSize(fontSize);
    doc.setTextColor(...color);
    const lines = doc.splitTextToSize(prepared, maxW) as string[];
    const lineH = fontSize * 0.44 + 1.1;
    for (const line of lines) {
      ensureSpace(lineH);
      doc.text(line, margin, y);
      y += lineH;
    }
    y += 2;
  };

  doc.setDrawColor(168, 126, 52);
  doc.setLineWidth(0.6);
  doc.line(margin, y - 4, pageW - margin, y - 4);

  writeWrapped(`${ch.category.toUpperCase()}  |  ${ch.points} PTS  |  ${ch.difficulty.toUpperCase()}`, 9, 'bold', [45, 92, 88]);
  writeWrapped(ch.title, 18, 'bold', [34, 23, 15]);
  writeWrapped(`Flag: ${ch.flag}`, 10, 'bold', [127, 41, 32], true);

  if (ch.pipeline.length > 0) {
    const chain = ch.pipeline.map((p) => p.label).join('  ->  ');
    writeWrapped(`Pipeline: ${chain}`, 9, 'normal', [76, 57, 40]);
  }

  writeWrapped('Challenge Description', 12, 'bold', [45, 92, 88]);
  writeWrapped(ch.description, 10.5);

  ensureSpace(8);
  doc.setFont('times', 'bold');
  doc.setFontSize(10.5);
  doc.setTextColor(34, 23, 15);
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
  } else {
    doc.setFont('times', 'normal');
    doc.setTextColor(108, 85, 64);
    doc.text('Artifact required', margin + labelW, y);
  }
  y += 6.5;

  writeWrapped('Triage & Core Vulnerability Summary', 12, 'bold', [45, 92, 88]);
  writeWrapped(ch.overview, 10.5);
  if (ch.mechanism) {
    writeWrapped(`Core Mechanism: ${ch.mechanism}`, 10);
  }

  if (ch.steps.length > 0) {
    writeWrapped('Chronological Investigation & Execution', 12, 'bold', [45, 92, 88]);
    ch.steps.forEach((step, idx) => {
      writeWrapped(`Step ${idx + 1}: ${step.title}`, 10.5, 'bold', [34, 23, 15]);
      if (step.explanation) {
        writeWrapped(step.explanation, 10);
      }
      if (step.script) {
        writeWrapped(step.script.filename ? `[Script: ${step.script.filename}]` : '[Command]', 9, 'bold', [76, 57, 40]);
        writeWrapped(step.script.content, 8, 'normal', [34, 23, 15], true);
      }
      if (step.output) {
        writeWrapped(`[Output: ${step.output.title}]`, 9, 'bold', [76, 57, 40]);
        writeWrapped(step.output.content, 8, 'normal', [34, 23, 15], true);
      }
      if (step.screenshots && step.screenshots.length > 0) {
        step.screenshots.forEach((shot) => {
          writeWrapped(`[Screenshot: ${shot.caption}] (${shot.src})`, 9, 'normal', [45, 92, 88]);
        });
      }
    });
  }

  writeWrapped('Takeaway', 12, 'bold', [45, 92, 88]);
  writeWrapped(ch.takeaway, 10.5);
}

export function exportChallengePdf(challenge: ChallengeWriteup): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  renderChallengeToDoc(doc, challenge, false);
  doc.save(`${challenge.slug}.pdf`);
}

export function exportCompletePdf(
  challenges: ChallengeWriteup[],
  meta: { teamName: string; event: string; rank: number; hintPenalty: number }
): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const rawPoints = challenges.reduce((acc, c) => acc + c.points, 0);
  const netPoints = rawPoints - meta.hintPenalty;

  doc.setFillColor(242, 230, 207);
  doc.rect(0, 0, 210, 297, 'F');
  doc.setDrawColor(168, 126, 52);
  doc.setLineWidth(1.2);
  doc.rect(12, 12, 186, 273);

  doc.setFont('times', 'bold');
  doc.setFontSize(28);
  doc.setTextColor(34, 23, 15);
  doc.text(`TEAM ${meta.teamName.toUpperCase()}`, 105, 85, { align: 'center' });

  doc.setFontSize(16);
  doc.setTextColor(45, 92, 88);
  doc.text(`${meta.event} — Complete Writeup Archive`, 105, 98, { align: 'center' });

  doc.setFont('times', 'normal');
  doc.setFontSize(12);
  doc.setTextColor(76, 57, 40);
  doc.text(`Unique Challenges Solved: ${challenges.length}`, 105, 124, { align: 'center' });
  doc.text(`Total Score: ${netPoints} pts (${rawPoints} gross - ${meta.hintPenalty} hint penalty)`, 105, 134, { align: 'center' });
  doc.text(`Final Rank: #${meta.rank}`, 105, 144, { align: 'center' });

  challenges.forEach((ch) => {
    renderChallengeToDoc(doc, ch, true);
  });

  doc.save(`NotSoSad_BypassCTF_Complete_Writeup.pdf`);
}
