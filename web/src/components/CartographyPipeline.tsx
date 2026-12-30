import React from 'react';
import { PipelineNode } from '../types';

interface Props {
  nodes: PipelineNode[];
  title: string;
}

export const CartographyPipeline: React.FC<Props> = ({ nodes, title }) => {
  if (!nodes || nodes.length === 0) return null;

  return (
    <div
      style={{
        margin: '1rem 0 1.25rem 0',
        padding: '0.85rem 0.95rem',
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
          fontSize: '0.72rem',
          letterSpacing: '0.12em',
          textTransform: 'uppercase',
          color: '#4c3928',
          marginBottom: '0.6rem',
        }}
      >
        Cartographic Exploit / Forensics Route — {title}
      </div>

      {/* Wrapped multi-stage strip: zero horizontal overflow */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          gap: '0.5rem',
        }}
      >
        {nodes.map((node, idx) => (
          <React.Fragment key={idx}>
            <div
              style={{
                flex: '1 1 140px',
                minWidth: '130px',
                maxWidth: '220px',
                padding: '0.5rem 0.65rem',
                background: 'linear-gradient(145deg, #f5e9cf 0%, #dfc596 100%)',
                border: '1.3px solid #8a6730',
                borderRadius: '5px',
                boxShadow: '0 2px 5px rgba(34, 23, 15, 0.08)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <span
                  className="font-display"
                  style={{
                    width: 18,
                    height: 18,
                    borderRadius: '50%',
                    background: '#2d5c58',
                    border: '1px solid #c69b48',
                    color: '#f6ecd7',
                    fontSize: '0.68rem',
                    fontWeight: 700,
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                  }}
                >
                  {idx + 1}
                </span>
                <span
                  className="font-display"
                  style={{
                    fontSize: '0.76rem',
                    fontWeight: 700,
                    color: '#22170f',
                    lineHeight: 1.2,
                  }}
                >
                  {node.label}
                </span>
              </div>
              {node.detail && (
                <div
                  style={{
                    marginTop: '0.25rem',
                    fontSize: '0.78rem',
                    color: '#4c3928',
                    lineHeight: 1.25,
                  }}
                >
                  {node.detail}
                </div>
              )}
            </div>

            {idx < nodes.length - 1 && (
              <svg
                width="18"
                height="14"
                viewBox="0 0 18 14"
                aria-hidden="true"
                style={{ flexShrink: 0 }}
              >
                <path
                  d="M1 7 H15 M11 2 L16 7 L11 12"
                  fill="none"
                  stroke="#2d5c58"
                  strokeWidth="1.8"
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
