import React from 'react';
import { PipelineNode } from '../types';

interface Props {
  nodes: PipelineNode[];
  title: string;
}

export const CartographyPipeline: React.FC<Props> = ({ nodes, title }) => {
  if (!nodes || nodes.length === 0) return null;

  const compactNodes = nodes.slice(0, 5);

  return (
    <div
      style={{
        margin: '0.9rem 0 1.15rem 0',
        padding: '0.75rem 0.9rem',
        background: 'rgba(235, 217, 184, 0.55)',
        border: '1px solid #b59259',
        borderRadius: '6px',
      }}
      role="region"
      aria-label={`Pipeline diagram for ${title}`}
    >
      <div
        className="font-display"
        style={{
          fontSize: '0.7rem',
          letterSpacing: '0.12em',
          textTransform: 'uppercase',
          color: '#4c3928',
          marginBottom: '0.55rem',
        }}
      >
        Cartographic Exploit / Forensics Route — {title}
      </div>

      {/* Single-row balanced stage strip on desktop, clean wrap on small screens */}
      <div className="pipeline-strip">
        {compactNodes.map((node, idx) => (
          <React.Fragment key={idx}>
            <div className="pipeline-node">
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.38rem' }}>
                <span className="pipeline-badge">{idx + 1}</span>
                <span className="pipeline-label">{node.label}</span>
              </div>
              {node.detail && <div className="pipeline-detail">{node.detail}</div>}
            </div>

            {idx < compactNodes.length - 1 && (
              <svg
                className="pipeline-arrow"
                width="14"
                height="12"
                viewBox="0 0 14 12"
                aria-hidden="true"
              >
                <path
                  d="M1 6 H12 M8 2 L12.5 6 L8 10"
                  fill="none"
                  stroke="#2d5c58"
                  strokeWidth="1.7"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            )}
          </React.Fragment>
        ))}
      </div>
    </div>
  );
};
