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
  Terminal,
  X,
} from 'lucide-react';
import { ChallengeWriteup, ScriptEntry } from '../types';
import { CartographyPipeline } from './CartographyPipeline';
import { exportChallengeMarkdown, exportChallengePdf } from '../utils/pdfExport';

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
        marginTop: '0.65rem',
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
  useEffect(() => {
    if (!challenge) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [challenge, onClose]);

  if (!challenge) return null;

  return (
    <div className="reader-backdrop" onClick={onClose}>
      <article className="reader-sheet" onClick={(e) => e.stopPropagation()}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            gap: '1rem',
            borderBottom: '2px solid #a87e34',
            paddingBottom: '0.9rem',
          }}
        >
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
              style={{ margin: '0.25rem 0 0 0', fontSize: '1.75rem', lineHeight: 1.2 }}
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
            }}
          >
            <X size={20} />
          </button>
        </div>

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
          {challenge.description}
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

        {/* Challenge Overview & Triage */}
        <h3 className="reader-section-title">Challenge Overview &amp; Triage</h3>
        <p style={{ margin: '0.3rem 0', whiteSpace: 'pre-line' }}>{challenge.overview}</p>

        {/* Core Mechanism / Vulnerability / Math */}
        <h3 className="reader-section-title">Core Mechanism / Vulnerability / Math</h3>
        <p style={{ margin: '0.3rem 0', whiteSpace: 'pre-line' }}>{challenge.mechanism}</p>

        {/* Step-by-Step Execution */}
        {challenge.steps.length > 0 && (
          <>
            <h3 className="reader-section-title">Step-by-Step Execution</h3>
            <ol style={{ margin: '0.4rem 0', paddingLeft: '1.35rem' }}>
              {challenge.steps.map((step, i) => (
                <li key={i} style={{ marginBottom: '0.45rem' }}>
                  {step}
                </li>
              ))}
            </ol>
          </>
        )}

        {/* Scripts & Terminal Output Proof */}
        {(challenge.scripts.length > 0 || challenge.terminalOutputs.length > 0) && (
          <>
            <h3 className="reader-section-title">Scripts &amp; Terminal Output Proof</h3>
            {challenge.scripts.map((scr, idx) => (
              <ScriptBlock key={idx} script={scr} />
            ))}
            {challenge.terminalOutputs.map((out, idx) => (
              <div key={idx} style={{ marginTop: '0.75rem' }}>
                <div
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.35rem',
                    fontSize: '0.78rem',
                    fontWeight: 700,
                    color: '#4c3928',
                    marginBottom: '0.25rem',
                  }}
                >
                  <Terminal size={13} />
                  {out.title}
                </div>
                <pre className="code-scroll" style={{ margin: 0 }}>
                  {out.content}
                </pre>
              </div>
            ))}
          </>
        )}

        {/* Evidence & Screenshots */}
        {challenge.screenshots.length > 0 && (
          <>
            <h3 className="reader-section-title">Evidence &amp; Screenshots</h3>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
                gap: '0.85rem',
                marginTop: '0.5rem',
              }}
            >
              {challenge.screenshots.map((shot, idx) => (
                <figure
                  key={idx}
                  style={{
                    margin: 0,
                    padding: '0.5rem',
                    background: 'rgba(235, 217, 184, 0.5)',
                    border: '1px solid #b59259',
                    borderRadius: '5px',
                  }}
                >
                  <a href={shot.src} target="_blank" rel="noreferrer">
                    <img
                      src={shot.src}
                      alt={shot.caption}
                      loading="lazy"
                      style={{
                        width: '100%',
                        height: 'auto',
                        maxHeight: '240px',
                        objectFit: 'contain',
                        borderRadius: '3px',
                        display: 'block',
                        background: '#1c140e',
                      }}
                    />
                  </a>
                  <figcaption
                    style={{
                      marginTop: '0.35rem',
                      fontSize: '0.78rem',
                      color: '#4c3928',
                      textAlign: 'center',
                    }}
                  >
                    {shot.caption}
                  </figcaption>
                </figure>
              ))}
            </div>
          </>
        )}

        {/* Verified Flag */}
        <h3 className="reader-section-title">Verified Flag</h3>
        <div className="flag-banner">{challenge.flag}</div>

        {/* Takeaway */}
        <h3 className="reader-section-title">Takeaway</h3>
        <p style={{ margin: '0.3rem 0 1.5rem 0' }}>{challenge.takeaway}</p>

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
              onClick={() => exportChallengeMarkdown(challenge)}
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
              onClick={() => exportChallengePdf(challenge)}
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
                cursor: 'pointer',
              }}
            >
              <Download size={15} />
              Export .PDF
            </button>
          </div>
        </div>
      </article>
    </div>
  );
};
