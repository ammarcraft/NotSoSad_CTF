import React from 'react';

function cleanMathExpr(expr: string): string {
  return expr
    .replace(/\\mathbb\{([A-Za-z])\}/g, '$1')
    .replace(/\\mathbf\{([A-Za-z])\}/g, '$1')
    .replace(/\\mathrm\{([^}]+)\}/g, '$1')
    .replace(/\\text\{([^}]+)\}/g, '$1')
    .replace(/\\le\b/g, '≤')
    .replace(/\\ge\b/g, '≥')
    .replace(/\\neq\b/g, '≠')
    .replace(/\\equiv\b/g, '≡')
    .replace(/\\approx\b/g, '≈')
    .replace(/\\times\b/g, '×')
    .replace(/\\cdot\b/g, '·')
    .replace(/\\oplus\b/g, '⊕')
    .replace(/\\pmod\{([^}]+)\}/g, '(mod $1)')
    .replace(/\\bmod\b/g, 'mod')
    .replace(/\\\|/g, '||')
    .replace(/\{([^}]+)\}/g, '$1')
    .replace(/\\/g, '')
    .trim();
}

export function normalizeInlineText(input: string): string {
  return input.replace(/\$([^$]+)\$/g, (_, inner) => cleanMathExpr(inner));
}

export const RichText: React.FC<{ text: string }> = ({ text }) => {
  const normalized = normalizeInlineText(text || '');
  // Split by inline code `...` and bold **...**
  const tokens = normalized.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);

  return (
    <>
      {tokens.map((tok, i) => {
        if (!tok) return null;
        if (tok.startsWith('`') && tok.endsWith('`') && tok.length >= 2) {
          return (
            <code
              key={i}
              className="font-mono"
              style={{
                fontSize: '0.86em',
                padding: '0.08rem 0.35rem',
                background: 'rgba(116, 83, 27, 0.14)',
                border: '1px solid rgba(138, 103, 48, 0.28)',
                borderRadius: '3px',
                color: '#2b1b10',
                wordBreak: 'break-word',
              }}
            >
              {tok.slice(1, -1)}
            </code>
          );
        }
        if (tok.startsWith('**') && tok.endsWith('**') && tok.length >= 4) {
          return <strong key={i}>{tok.slice(2, -2)}</strong>;
        }
        return <React.Fragment key={i}>{tok}</React.Fragment>;
      })}
    </>
  );
};
