import React from 'react';
import { Download, FileText, X } from 'lucide-react';
import { ChallengeWriteup } from '../types';
import { CartographyPipeline } from './CartographyPipeline';
import { exportChallengeMarkdown, exportChallengePdf } from '../utils/pdfExport';

interface Props {
  challenge: ChallengeWriteup | null;
  onClose: () => void;
}

export const ChallengeReaderModal: React.FC<Props> = ({ challenge, onClose }) => {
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
              {challenge.category} · {challenge.points} pts · {challenge.difficulty.toUpperCase()}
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

        <h3 className="reader-section-title">Objective</h3>
        <p style={{ margin: '0.3rem 0' }}>{challenge.objective}</p>

        <h3 className="reader-section-title">Triage &amp; Recon</h3>
        <p style={{ margin: '0.3rem 0', whiteSpace: 'pre-line' }}>{challenge.triage}</p>

        <h3 className="reader-section-title">Core Approach</h3>
        <p style={{ margin: '0.3rem 0', whiteSpace: 'pre-line' }}>{challenge.approach}</p>

        {challenge.keySteps.length > 0 && (
          <>
            <h3 className="reader-section-title">Key Execution Steps</h3>
            <ol style={{ margin: '0.4rem 0', paddingLeft: '1.35rem' }}>
              {challenge.keySteps.map((step, i) => (
                <li key={i} style={{ marginBottom: '0.35rem' }}>
                  {step}
                </li>
              ))}
            </ol>
          </>
        )}

        {challenge.codeSnippet && (
          <>
            <h3 className="reader-section-title">Solve Script / Commands</h3>
            <pre className="code-scroll">{challenge.codeSnippet}</pre>
          </>
        )}

        <h3 className="reader-section-title">Verified Flag</h3>
        <div className="flag-banner">{challenge.flag}</div>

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
