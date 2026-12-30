import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  FolderArchive,
  Globe,
  X,
  ZoomIn,
} from 'lucide-react';
import { ChallengeWriteup, ScreenshotEntry, ScriptEntry } from '../types';
import { CartographyPipeline } from './CartographyPipeline';
import { RichText } from './RichText';

interface Props {
  challenge: ChallengeWriteup | null;
  onClose: () => void;
}

const ScriptBlock: React.FC<{ script: ScriptEntry }> = ({ script }) => {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(script.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleDownload = () => {
    if (!script.filename) return;
    const blob = new Blob([script.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = script.filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const lineCount = script.content.split('\n').length;

  return (
    <div
      style={{
        marginTop: '0.6rem',
        border: '1px solid #8a6730',
        borderRadius: '5px',
        background: 'rgba(38, 27, 20, 0.06)',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '0.5rem',
          padding: '0.5rem 0.75rem',
          background: 'rgba(226, 206, 169, 0.75)',
          borderBottom: expanded ? '1px solid #8a6730' : 'none',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
          <FileCode2 size={15} color="#2d5c58" />
          <span className="font-mono" style={{ fontSize: '0.8rem', fontWeight: 600, color: '#22170f' }}>
            {script.filename || `Inline ${script.language || 'shell'} command`}
          </span>
          <span style={{ fontSize: '0.75rem', color: '#5c4632' }}>
            ({lineCount} {lineCount === 1 ? 'line' : 'lines'})
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            aria-expanded={expanded}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.3rem',
              padding: '0.26rem 0.6rem',
              fontFamily: 'Cinzel, serif',
              fontSize: '0.72rem',
              fontWeight: 700,
              background: expanded ? '#2d5c58' : '#efe1c4',
              color: expanded ? '#f6ecd7' : '#22170f',
              border: '1px solid #8a6730',
              borderRadius: '4px',
              cursor: 'pointer',
            }}
          >
            {expanded ? <EyeOff size={13} /> : <Eye size={13} />}
            {expanded ? 'Hide script' : 'View script'}
          </button>

          <button
            type="button"
            onClick={handleCopy}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.3rem',
              padding: '0.26rem 0.6rem',
              fontFamily: 'Cinzel, serif',
              fontSize: '0.72rem',
              fontWeight: 700,
              background: '#efe1c4',
              color: '#22170f',
              border: '1px solid #8a6730',
              borderRadius: '4px',
              cursor: 'pointer',
            }}
          >
            {copied ? <Check size={13} /> : <Copy size={13} />}
            {copied ? 'Copied' : 'Copy'}
          </button>

          {script.filename && (
            <button
              type="button"
              onClick={handleDownload}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.3rem',
                padding: '0.26rem 0.6rem',
                fontFamily: 'Cinzel, serif',
                fontSize: '0.72rem',
                fontWeight: 700,
                background: '#35251c',
                color: '#f6ecd7',
                border: '1px solid #a87e34',
                borderRadius: '4px',
                cursor: 'pointer',
              }}
            >
              <Download size={13} />
              Download
            </button>
          )}
        </div>
      </div>

      {expanded && (
        <pre className="code-scroll" style={{ margin: 0, borderRadius: 0, border: 'none' }}>
          {script.content}
        </pre>
      )}
    </div>
  );
};

export const ChallengeReaderModal: React.FC<Props> = ({ challenge, onClose }) => {
  const [lightboxShot, setLightboxShot] = useState<ScreenshotEntry | null>(null);
  const [exportingPdf, setExportingPdf] = useState(false);

  useEffect(() => {
    if (!challenge) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (lightboxShot) {
          setLightboxShot(null);
        } else {
          onClose();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [challenge, lightboxShot, onClose]);

  if (!challenge) return null;

  return (
    <div className="reader-backdrop" onClick={onClose}>
      <article className="reader-sheet reader-sheet-sticky" onClick={(e) => e.stopPropagation()}>
        <div className="reader-sticky-header">
          <div>
            <div
              className="font-display"
              style={{
                fontSize: '0.78rem',
                letterSpacing: '0.12em',
                textTransform: 'uppercase',
                color: '#2d5c58',
                fontWeight: 700,
              }}
            >
              {challenge.category} · {challenge.points} PTS · {challenge.difficulty.toUpperCase()}
            </div>
            <h2
              className="font-display"
              style={{ margin: '0.2rem 0 0 0', fontSize: '1.65rem', lineHeight: 1.2 }}
            >
              {challenge.title}
            </h2>
          </div>
          <button
            onClick={onClose}
            aria-label="Close writeup"
            style={{
              background: 'rgba(34, 23, 15, 0.08)',
              border: '1px solid #8a6730',
              borderRadius: '4px',
              padding: '0.4rem',
              cursor: 'pointer',
              color: '#22170f',
              flexShrink: 0,
            }}
          >
            <X size={20} />
          </button>
        </div>

        <div className="reader-body">

        <CartographyPipeline nodes={challenge.pipeline} title={challenge.title} />

        {/* Challenge Description + Standardized File: Line */}
        <h3 className="reader-section-title">Challenge Description</h3>
        <blockquote
          style={{
            margin: '0.4rem 0 0.65rem 0',
            padding: '0.65rem 1rem',
            borderLeft: '3px solid #a87e34',
            background: 'rgba(235, 217, 184, 0.45)',
            borderRadius: '0 5px 5px 0',
            fontStyle: 'italic',
            color: '#3b2b1d',
          }}
        >
          <RichText text={challenge.description} />
        </blockquote>

        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            gap: '0.5rem',
            marginBottom: '0.85rem',
            fontSize: '0.96rem',
          }}
        >
          <span className="font-display" style={{ fontWeight: 700, color: '#22170f' }}>
            File:
          </span>
          {challenge.artifactUrl ? (
            <>
              <a
                href={challenge.artifactUrl}
                target="_blank"
                rel="noreferrer"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.35rem',
                  color: '#2d5c58',
                  fontWeight: 700,
                  textDecoration: 'underline',
                }}
              >
                <FolderArchive size={15} />
                Download / View Artifact
                <ExternalLink size={12} />
              </a>
              {challenge.artifactFiles && challenge.artifactFiles.length > 0 && (
                <span className="font-mono" style={{ fontSize: '0.74rem', color: '#5c4632' }}>
                  ({challenge.artifactFiles.slice(0, 3).join(', ')})
                </span>
              )}
            </>
          ) : challenge.noArtifact ? (
            <span
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                color: '#5c4632',
                fontStyle: 'italic',
              }}
            >
              <Globe size={14} />
              Event-homepage web asset (no standalone download)
            </span>
          ) : (
            <span
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                color: '#6c5540',
                fontWeight: 600,
              }}
            >
              <Globe size={14} />
              Artifact required
            </span>
          )}
        </div>

        {/* Triage & Core Vulnerability Summary */}
        <h3 className="reader-section-title">Triage &amp; Core Vulnerability Summary</h3>
        <p style={{ margin: '0.3rem 0', whiteSpace: 'pre-line' }}>
          <RichText text={challenge.overview} />
        </p>
        {challenge.mechanism && (
          <p style={{ margin: '0.55rem 0 0 0', whiteSpace: 'pre-line', color: '#2c1e13' }}>
            <strong>Core Mechanism: </strong>
            <RichText text={challenge.mechanism} />
          </p>
        )}

        {/* Chronological Step-by-Step Progression (Step -> Script -> Output -> Screenshot) */}
        {challenge.steps.length > 0 && (
          <>
            <h3 className="reader-section-title">Chronological Investigation &amp; Execution</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', marginTop: '0.65rem' }}>
              {challenge.steps.map((step, idx) => (
                <section
                  key={idx}
                  style={{
                    padding: '0.9rem 1.05rem',
                    background: 'rgba(255, 249, 236, 0.55)',
                    border: '1px solid rgba(168, 126, 52, 0.5)',
                    borderRadius: '6px',
                  }}
                >
                  <div
                    className="font-display"
                    style={{
                      fontSize: '0.96rem',
                      fontWeight: 700,
                      color: '#22170f',
                      marginBottom: '0.35rem',
                    }}
                  >
                    Step {idx + 1}: <RichText text={step.title} />
                  </div>

                  {step.explanation && (
                    <p style={{ margin: '0 0 0.5rem 0', lineHeight: 1.5 }}>
                      <RichText text={step.explanation} />
                    </p>
                  )}

                  {step.script && <ScriptBlock script={step.script} />}

                  {/* Full-width 1-column screenshots directly under the step */}
                  {step.screenshots && step.screenshots.length > 0 && (
                    <div
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.85rem',
                        marginTop: '0.75rem',
                      }}
                    >
                      {step.screenshots.map((shot, sIdx) => (
                        <figure
                          key={sIdx}
                          style={{
                            margin: 0,
                            padding: '0.55rem',
                            background: 'rgba(235, 217, 184, 0.6)',
                            border: '1px solid #b59259',
                            borderRadius: '5px',
                          }}
                        >
                          <button
                            type="button"
                            onClick={() => setLightboxShot(shot)}
                            style={{
                              position: 'relative',
                              display: 'block',
                              width: '100%',
                              padding: 0,
                              border: 'none',
                              background: '#1c140e',
                              borderRadius: '4px',
                              cursor: 'zoom-in',
                              overflow: 'hidden',
                            }}
                            title="Click to zoom screenshot"
                          >
                            <img
                              src={shot.src}
                              alt={shot.caption}
                              loading="lazy"
                              decoding="async"
                              style={{
                                width: '100%',
                                height: 'auto',
                                maxHeight: '460px',
                                objectFit: 'contain',
                                display: 'block',
                              }}
                            />
                            <span
                              style={{
                                position: 'absolute',
                                right: 8,
                                bottom: 8,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.25rem',
                                padding: '0.2rem 0.45rem',
                                borderRadius: '4px',
                                background: 'rgba(28, 20, 14, 0.82)',
                                color: '#f6ecd7',
                                fontSize: '0.72rem',
                              }}
                            >
                              <ZoomIn size={12} /> Zoom
                            </span>
                          </button>
                          <figcaption
                            style={{
                              marginTop: '0.4rem',
                              fontSize: '0.82rem',
                              color: '#4c3928',
                              textAlign: 'center',
                            }}
                          >
                            {shot.caption}
                          </figcaption>
                        </figure>
                      ))}
                    </div>
                  )}
                </section>
              ))}
            </div>
          </>
        )}

        {/* Verified Flag */}
        <h3 className="reader-section-title">Verified Flag</h3>
        <div className="flag-banner">{challenge.flag}</div>

        {/* Takeaway */}
        <h3 className="reader-section-title">Takeaway</h3>
        <p style={{ margin: '0.3rem 0 1.5rem 0' }}>
          <RichText text={challenge.takeaway} />
        </p>

        {/* Per-challenge Clipping Control */}
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
            paddingTop: '1rem',
            borderTop: '1.5px dashed #8a6730',
          }}
        >
          <span
            className="font-display"
            style={{ fontSize: '0.82rem', letterSpacing: '0.08em', color: '#4c3928' }}
          >
            CLIP THIS EXPEDITION LOG
          </span>
          <div style={{ display: 'flex', gap: '0.6rem' }}>
            <button
              onClick={async () => {
                const { exportChallengeMarkdown } = await import('../utils/pdfExport');
                exportChallengeMarkdown(challenge);
              }}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.4rem',
                padding: '0.5rem 0.9rem',
                fontFamily: 'Cinzel, serif',
                fontSize: '0.78rem',
                fontWeight: 700,
                background: '#efe1c4',
                color: '#22170f',
                border: '1px solid #8a6730',
                borderRadius: '4px',
                cursor: 'pointer',
              }}
            >
              <FileText size={15} />
              Export .MD
            </button>
            <button
              disabled={exportingPdf}
              onClick={async () => {
                setExportingPdf(true);
                try {
                  const { exportChallengePdf } = await import('../utils/pdfExport');
                  await exportChallengePdf(challenge);
                } finally {
                  setExportingPdf(false);
                }
              }}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.4rem',
                padding: '0.5rem 0.9rem',
                fontFamily: 'Cinzel, serif',
                fontSize: '0.78rem',
                fontWeight: 700,
                background: '#2d5c58',
                color: '#f6ecd7',
                border: '1px solid #c69b48',
                borderRadius: '4px',
                cursor: exportingPdf ? 'wait' : 'pointer',
                opacity: exportingPdf ? 0.78 : 1,
              }}
            >
              <Download size={15} />
              {exportingPdf ? 'Generating PDF…' : 'Export .PDF'}
            </button>
          </div>
        </div>
        </div>
      </article>

      {/* Lightbox Overlay */}
      {lightboxShot && (
        <div
          className="reader-backdrop"
          style={{ zIndex: 80, background: 'rgba(12, 8, 5, 0.9)' }}
          onClick={(e) => {
            e.stopPropagation();
            setLightboxShot(null);
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              maxWidth: '94vw',
              maxHeight: '92vh',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              gap: '0.65rem',
            }}
          >
            <img
              src={lightboxShot.src}
              alt={lightboxShot.caption}
              style={{
                maxWidth: '92vw',
                maxHeight: '82vh',
                objectFit: 'contain',
                border: '2px solid #c69b48',
                borderRadius: '6px',
                background: '#1c140e',
              }}
            />
            <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', color: '#f6ecd7' }}>
              <span style={{ fontSize: '0.92rem' }}>{lightboxShot.caption}</span>
              <button
                type="button"
                onClick={() => setLightboxShot(null)}
                style={{
                  padding: '0.3rem 0.75rem',
                  fontFamily: 'Cinzel, serif',
                  fontSize: '0.75rem',
                  fontWeight: 700,
                  background: '#7f2920',
                  color: '#faf0da',
                  border: '1px solid #c69b48',
                  borderRadius: '4px',
                  cursor: 'pointer',
                }}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
