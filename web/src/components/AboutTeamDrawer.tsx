import React from 'react';
import { ExternalLink, Github, X } from 'lucide-react';
import { TEAM_MEMBERS } from '../data/team';

interface Props {
  open: boolean;
  onClose: () => void;
}

export const AboutTeamDrawer: React.FC<Props> = ({ open, onClose }) => {
  if (!open) return null;

  return (
    <div
      className="reader-backdrop"
      style={{ justifyContent: 'flex-end', padding: 0 }}
      onClick={onClose}
    >
      <aside
        onClick={(e) => e.stopPropagation()}
        style={{
          width: '100%',
          maxWidth: '470px',
          height: '100vh',
          overflowY: 'auto',
          background: 'linear-gradient(180deg, #f5ead2 0%, #e5cfa8 100%)',
          borderLeft: '2.5px solid #a87e34',
          boxShadow: '-12px 0 40px rgba(20, 12, 6, 0.45)',
          padding: '1.65rem 1.5rem',
          color: '#22170f',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            borderBottom: '1.5px solid #a87e34',
            paddingBottom: '0.75rem',
            marginBottom: '1.25rem',
          }}
        >
          <div>
            <h2 className="font-display" style={{ margin: 0, fontSize: '1.3rem' }}>
              Team NotSoSad
            </h2>
            <div style={{ fontSize: '0.85rem', color: '#5c4632' }}>
              Bypass CTF 2026–27 · Cartographers &amp; Operators
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close team drawer"
            style={{
              background: 'transparent',
              border: '1px solid #8a6730',
              borderRadius: '4px',
              padding: '0.35rem',
              cursor: 'pointer',
              color: '#22170f',
            }}
          >
            <X size={18} />
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {TEAM_MEMBERS.map((member) => (
            <div
              key={member.githubUsername}
              style={{
                background: 'rgba(255, 249, 236, 0.72)',
                border: '1.5px solid #b59259',
                borderRadius: '6px',
                padding: '1.1rem',
                boxShadow: '0 3px 10px rgba(45, 30, 15, 0.1)',
              }}
            >
              {/* GitHub Profile Embed Card */}
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.85rem',
                  marginBottom: '0.8rem',
                  paddingBottom: '0.75rem',
                  borderBottom: '1px dashed rgba(138, 103, 48, 0.45)',
                }}
              >
                <img
                  src={`https://avatars.githubusercontent.com/${member.githubUsername}?size=96`}
                  alt={`${member.name} avatar`}
                  width={54}
                  height={54}
                  style={{
                    borderRadius: '50%',
                    border: '2px solid #a87e34',
                    background: '#dfc596',
                    objectFit: 'cover',
                  }}
                />
                <div style={{ flex: 1 }}>
                  <div className="font-display" style={{ fontWeight: 700, fontSize: '1.08rem' }}>
                    {member.name}{' '}
                    <span className="font-mono" style={{ fontSize: '0.84rem', color: '#2d5c58' }}>
                      {member.handle}
                    </span>
                  </div>
                  <a
                    href={member.githubUrl}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.35rem',
                      fontSize: '0.84rem',
                      color: '#7f2920',
                      textDecoration: 'none',
                      fontWeight: 600,
                      marginTop: '0.15rem',
                    }}
                  >
                    <Github size={14} />
                    github.com/{member.githubUsername}
                    <ExternalLink size={12} />
                  </a>
                </div>
              </div>

              <p style={{ margin: '0 0 0.55rem 0', fontSize: '0.92rem', color: '#3b2b1d' }}>
                <strong>Education:</strong> {member.degree}, {member.institution}
              </p>

              <div style={{ marginBottom: '0.6rem' }}>
                <div
                  className="font-display"
                  style={{ fontSize: '0.75rem', letterSpacing: '0.08em', color: '#2d5c58' }}
                >
                  KEY PROJECTS
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', marginTop: '0.3rem' }}>
                  {member.projects.map((proj) => (
                    <span
                      key={proj}
                      className="font-mono"
                      style={{
                        fontSize: '0.75rem',
                        padding: '0.15rem 0.5rem',
                        background: '#2b1e15',
                        color: '#f5ead2',
                        borderRadius: '3px',
                        border: '1px solid #a87e34',
                      }}
                    >
                      {proj}
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <div
                  className="font-display"
                  style={{ fontSize: '0.75rem', letterSpacing: '0.08em', color: '#2d5c58' }}
                >
                  INTERESTS &amp; HOBBIES
                </div>
                <p style={{ margin: '0.25rem 0 0 0', fontSize: '0.9rem', color: '#4c3928' }}>
                  {member.hobbies.join(' · ')}
                </p>
              </div>
            </div>
          ))}
        </div>
      </aside>
    </div>
  );
};
