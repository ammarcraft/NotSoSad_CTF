import React, { useEffect, useState } from 'react';
import { ChevronDown, ExternalLink, Github, X } from 'lucide-react';
import { TEAM_MEMBERS } from '../data/team';
import { playScrollSfx } from '../utils/audioEngine';

interface Props {
  open: boolean;
  onClose: () => void;
  sfxMuted?: boolean;
}

const CLOSE_DURATION_MS = 780;

export const AboutTeamDrawer: React.FC<Props> = ({ open, onClose, sfxMuted = false }) => {
  const [mounted, setMounted] = useState(open);
  const [closing, setClosing] = useState(false);
  const [expandedMap, setExpandedMap] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (open) {
      setMounted(true);
      setClosing(false);
      playScrollSfx('open', sfxMuted);
      return;
    }
    if (mounted) {
      setClosing(true);
      playScrollSfx('close', sfxMuted);
      const timer = window.setTimeout(() => {
        setMounted(false);
        setClosing(false);
      }, CLOSE_DURATION_MS);
      return () => window.clearTimeout(timer);
    }
  }, [open, mounted, sfxMuted]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, onClose]);

  if (!mounted) return null;

  const toggleMember = (username: string) => {
    setExpandedMap((prev) => ({ ...prev, [username]: !prev[username] }));
  };

  const stateClass = closing ? 'is-closing' : 'is-opening';

  return (
    <div className={`reader-backdrop scroll-backdrop ${stateClass}`} onClick={onClose}>
      <div
        className={`scroll-modal-wrap ${stateClass}`}
        role="dialog"
        aria-modal="true"
        aria-label="About Team NotSoSad"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Top Scroll Rod */}
        <div className="scroll-rod scroll-rod--top" aria-hidden="true" />

        {/* Unrolled Ancient Parchment Scroll */}
        <div className="scroll-parchment">
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              borderBottom: '1.5px solid #a87e34',
              paddingBottom: '0.75rem',
              marginBottom: '1.2rem',
            }}
          >
            <div>
              <h2 className="font-display" style={{ margin: 0, fontSize: '1.45rem', letterSpacing: '0.06em' }}>
                TEAM NOTSOSAD
              </h2>
              <div style={{ fontSize: '0.88rem', color: '#5c4632' }}>
                Bypass CTF 2026–27 · Hover or select a cartographer to unroll dossier
              </div>
            </div>
            <button
              onClick={onClose}
              aria-label="Close About Team modal"
              style={{
                background: 'rgba(34, 23, 15, 0.08)',
                border: '1px solid #8a6730',
                borderRadius: '4px',
                padding: '0.35rem',
                cursor: 'pointer',
                color: '#22170f',
              }}
            >
              <X size={19} />
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {TEAM_MEMBERS.map((member) => {
              const isOpen = !!expandedMap[member.githubUsername];
              return (
                <div
                  key={member.githubUsername}
                  tabIndex={0}
                  role="button"
                  aria-expanded={isOpen}
                  onClick={() => toggleMember(member.githubUsername)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      toggleMember(member.githubUsername);
                    }
                  }}
                  className={`member-scroll-card ${isOpen ? 'is-open' : ''}`}
                >
                  {/* Compact Header Card */}
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.9rem',
                    }}
                  >
                    <img
                      src={`https://avatars.githubusercontent.com/${member.githubUsername}?size=96`}
                      alt={`${member.name} avatar`}
                      width={52}
                      height={52}
                      style={{
                        borderRadius: '50%',
                        border: '2px solid #a87e34',
                        background: '#dfc596',
                        objectFit: 'cover',
                        flexShrink: 0,
                      }}
                    />
                    <div style={{ flex: 1 }}>
                      <div className="font-display" style={{ fontWeight: 700, fontSize: '1.12rem', letterSpacing: '0.05em' }}>
                        {member.name.toUpperCase()}{' '}
                        <span className="font-mono" style={{ fontSize: '0.86rem', color: '#2d5c58', fontWeight: 600 }}>
                          {member.handle}
                        </span>
                      </div>
                      <a
                        href={member.githubUrl}
                        target="_blank"
                        rel="noreferrer"
                        onClick={(e) => e.stopPropagation()}
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.35rem',
                          fontSize: '0.86rem',
                          color: '#7f2920',
                          textDecoration: 'none',
                          fontWeight: 600,
                          marginTop: '0.12rem',
                        }}
                      >
                        <Github size={14} />
                        github.com/{member.githubUsername}
                        <ExternalLink size={12} />
                      </a>
                    </div>
                    <ChevronDown
                      size={18}
                      style={{
                        color: '#6c5540',
                        transform: isOpen ? 'rotate(180deg)' : 'rotate(0deg)',
                        transition: 'transform 0.25s ease',
                        flexShrink: 0,
                      }}
                    />
                  </div>

                  {/* Smooth Hover / Focus / Click Slide-Down Panel */}
                  <div className="member-details-collapse">
                    <div className="member-details-inner">
                      <div
                        style={{
                          marginTop: '0.85rem',
                          paddingTop: '0.8rem',
                          borderTop: '1px dashed rgba(138, 103, 48, 0.45)',
                        }}
                      >
                        <p style={{ margin: '0 0 0.6rem 0', fontSize: '0.94rem', color: '#3b2b1d' }}>
                          <strong>Education:</strong> {member.degree}, {member.institution}
                        </p>

                        <div style={{ marginBottom: '0.6rem' }}>
                          <div
                            className="font-display"
                            style={{ fontSize: '0.75rem', letterSpacing: '0.08em', color: '#2d5c58', fontWeight: 700 }}
                          >
                            PROJECTS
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
                            style={{ fontSize: '0.75rem', letterSpacing: '0.08em', color: '#2d5c58', fontWeight: 700 }}
                          >
                            INTERESTS &amp; HOBBIES
                          </div>
                          <p style={{ margin: '0.22rem 0 0 0', fontSize: '0.92rem', color: '#4c3928' }}>
                            {member.hobbies.join(' · ')}
                          </p>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Bottom Scroll Rod */}
        <div className="scroll-rod scroll-rod--bottom" aria-hidden="true" />
      </div>
    </div>
  );
};
