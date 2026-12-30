import React from 'react';
import { PipelineNode } from '../types';

interface Props {
  nodes: PipelineNode[];
  title: string;
}

export const CartographyPipeline: React.FC<Props> = ({ nodes, title }) => {
  if (!nodes || nodes.length === 0) return null;

  const nodeW = 156;
  const nodeH = 62;
  const gap = 36;
  const padX = 20;
  const totalW = padX * 2 + nodes.length * nodeW + (nodes.length - 1) * gap;
  const svgH = 122;

  return (
    <div
      style={{
        margin: '1rem 0 1.25rem 0',
        padding: '0.75rem',
        background: 'rgba(235, 217, 184, 0.55)',
        border: '1px solid #b59259',
        borderRadius: '6px',
        overflowX: 'auto',
      }}
    >
      <div
        className="font-display"
        style={{
          fontSize: '0.72rem',
          letterSpacing: '0.12em',
          textTransform: 'uppercase',
          color: '#4c3928',
          marginBottom: '0.45rem',
        }}
      >
        Cartographic Exploit / Forensics Route — {title}
      </div>
      <svg
        width={totalW}
        height={svgH}
        viewBox={`0 0 ${totalW} ${svgH}`}
        role="img"
        aria-label={`Pipeline diagram for ${title}`}
        style={{ display: 'block', minWidth: '100%' }}
      >
        <defs>
          <linearGradient id="brassNode" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#f5e9cf" />
            <stop offset="100%" stopColor="#dfc596" />
          </linearGradient>
          <marker
            id="rhumbArrow"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#2d5c58" />
          </marker>
        </defs>

        {/* Subtle rhumb-line grid */}
        <line
          x1="0"
          y1={svgH / 2}
          x2={totalW}
          y2={svgH / 2}
          stroke="#8a6730"
          strokeOpacity="0.18"
          strokeDasharray="3 5"
        />

        {nodes.map((node, idx) => {
          const x = padX + idx * (nodeW + gap);
          const y = 26;
          const nextX = x + nodeW + gap;
          const shortLabel =
            node.label.length > 22 ? node.label.slice(0, 20) + '…' : node.label;
          const shortDetail =
            node.detail && node.detail.length > 24
              ? node.detail.slice(0, 22) + '…'
              : node.detail;

          return (
            <g key={idx}>
              {idx < nodes.length - 1 && (
                <path
                  d={`M ${x + nodeW + 2} ${y + nodeH / 2} L ${nextX - 4} ${y + nodeH / 2}`}
                  stroke="#2d5c58"
                  strokeWidth="1.8"
                  strokeDasharray="5 3"
                  markerEnd="url(#rhumbArrow)"
                />
              )}
              <rect
                x={x}
                y={y}
                width={nodeW}
                height={nodeH}
                rx="5"
                fill="url(#brassNode)"
                stroke="#8a6730"
                strokeWidth="1.4"
              />
              <circle
                cx={x + 12}
                cy={y + 13}
                r="6.5"
                fill="#2d5c58"
                stroke="#c69b48"
                strokeWidth="1"
              />
              <text
                x={x + 12}
                y={y + 16.5}
                textAnchor="middle"
                fontSize="8.5"
                fontWeight="700"
                fill="#f6ecd7"
                fontFamily="Cinzel, serif"
              >
                {idx + 1}
              </text>
              <text
                x={x + 24}
                y={y + 17}
                fontSize="10.5"
                fontWeight="700"
                fill="#22170f"
                fontFamily="Cinzel, serif"
              >
                {shortLabel}
              </text>
              {shortDetail && (
                <text
                  x={x + 10}
                  y={y + 42}
                  fontSize="10.5"
                  fill="#4c3928"
                  fontFamily="EB Garamond, serif"
                >
                  {shortDetail}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
};
