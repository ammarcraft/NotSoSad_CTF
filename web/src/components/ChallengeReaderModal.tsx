import React, { useState } from 'react';
import { Check, Copy, Download, ExternalLink, FileText, FolderArchive, Globe, X } from 'lucide-react';
import { ChallengeWriteup } from '../types';
import { CartographyPipeline } from './CartographyPipeline';
import { exportChallengeMarkdown, exportChallengePdf } from '../utils/pdfExport';

interface Props {
  challenge: ChallengeWriteup | null;
  onClose: () => void;
}

export const ChallengeReaderModal: React.FC<Props> = ({ challenge, onClose }) => {
  const [copied, setCopied] = useState(false);

  if (!challenge) return null;

  const handleCopyCode = async () => {
    if (!challenge.codeSnippet) return;
    try {
      await navigator.clipboard.writeText(challenge.codeSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors in restricted contexts
    }
  };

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

        {/* Challenge Description */}
        <h3 className="reader-section-title">Challenge Description</h3>
        <blockquote
          style={{
            margin: '0.4rem 0 0.8rem 0',
            padding: '0.65rem 1rem',
            borderLeft: '3px solid #a87e34',
            background: 'rgba(235, 217, 184, 0.45)',
            borderRadius: '0 5px 5px 0',
            fontStyle: 'italic',
            color: '#3b2b1d',
          }}
        >
          {challenge.summary}
        </blockquote>

        {/* Artifact / Resource Link */}
        <h3 className="reader-section-title">Artifact / Resource Link</h3>
        {challenge.artifactUrl ? (
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.75rem',
              padding: '0.65rem 0.9rem',
              background: 'rgba(45, 92, 88, 0.08)',
              border: '1px solid rgba(45, 92, 88, 0.35)',
              borderRadius: '5px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
              <FolderArchive size={17} color="#2d5c58" />
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.94rem' }}>
                  {challenge.artifactLabel || 'Repository Artifact Archive'}
                </div>
                {challenge.artifactFiles && challenge.artifactFiles.length > 0 && (
                  <div className="font-mono" style={{ fontSize: '0.74rem', color: '#4c3928' }}>
                    {challenge.artifactFiles.slice(0, 4).join(' · ')}
                  </div>
                )}
              </div>
            </div>
            <a
              href={challenge.artifactUrl}
              target="_blank"
              rel="noreferrer"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                padding: '0.38rem 0.78rem',
                fontFamily: 'Cinzel, serif',
                fontSize: '0.75rem',
                fontWeight: 700,
                background: '#2d5c58',
                color: '#f6ecd7',
                borderRadius: '4px',
                textDecoration: 'none',
                border: '1px solid #c69b48',
              }}
            >
              View on GitHub
              <ExternalLink size={13} />
            </a>
          </div>
        ) : (
          <div
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.5rem',
              padding: '0.45rem 0.85rem',
              background: 'rgba(138, 103, 48, 0.14)',
              border: '1px solid #a87e34',
              borderRadius: '4px',
              fontSize: '0.88rem',
              color: '#4c3928',
              fontWeight: 600,
            }}
          >
            <Globe size={15} />
            Remote / Reference Only (No local binary)
          </div>
        )}

        {/* Challenge Overview & Key Insight */}
        <h3 className="reader-section-title">Challenge Overview &amp; Key Insight</h3>
        <p style={{ margin: '0.3rem 0', whiteSpace: 'pre-line' }}>{challenge.objective}</p>
        {challenge.triage && (
          <p style={{ margin: '0.45rem 0 0 0', whiteSpace: 'pre-line', color: '#3b2b1d' }}>
            <strong>Recon &amp; Observations:</strong> {challenge.triage}
          </p>
        )}

        {/* Step-by-Step Approach / Exploit / Math */}
        <h3 className="reader-section-title">Step-by-Step Approach / Exploit / Math</h3>
        {challenge.approach && (
          <p style={{ margin: '0.3rem 0 0.65rem 0', whiteSpace: 'pre-line' }}>{challenge.approach}</p>
        )}
        {challenge.keySteps.length > 0 && (
          <ol style={{ margin: '0.4rem 0', paddingLeft: '1.35rem' }}>
            {challenge.keySteps.map((step, i) => (
              <li key={i} style={{ marginBottom: '0.4rem' }}>
                {step}
              </li>
            ))}
          </ol>
        )}

        {/* Key Commands / Script */}
        {challenge.codeSnippet && (
          <>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                marginTop: '1.35rem',
              }}
            >
              <h3 className="reader-section-title" style={{ margin: 0, flex: 1 }}>
                Key Commands / Script
              </h3>
              <button
                onClick={handleCopyCode}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.3rem',
                  padding: '0.25rem 0.6rem',
                  marginLeft: '0.75rem',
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
            </div>
            <pre className="code-scroll">{challenge.codeSnippet}</pre>
          </>
        )}

        {/* Verified Flag */}
        <h3 className="reader-section-title">Verified Flag</h3>
        <div className="flag-banner">{challenge.flag}</div>

        {/* Takeaway */}
        <h3 className="reader-section-title">Takeaway</h3>
        <p style={{ margin: '0.3rem 0 1.5rem 0' }}>{challenge.takeaway}</p>

        {/* Per-challenge Clipping Control at bottom of solution scroll */}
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
