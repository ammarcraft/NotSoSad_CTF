import React, { useMemo, useState } from 'react';
import { Compass, Download, Search, Users } from 'lucide-react';
import { CHALLENGES } from './data/challenges';
import { CTF_META } from './data/team';
import { ChallengeWriteup } from './types';
import { InteractiveCompass } from './components/InteractiveCompass';
import { AboutTeamDrawer } from './components/AboutTeamDrawer';
import { ChallengeReaderModal } from './components/ChallengeReaderModal';
import { exportCompletePdf } from './utils/pdfExport';

const CATEGORY_ORDER = [
  'Cryptography',
  'Forensics',
  'Hardware',
  'Miscellaneous',
  'OSINT',
  'PWN',
  'Reverse Engineering',
  'Steganography',
  'Web',
];

export const App: React.FC = () => {
  const [search, setSearch] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('All');
  const [activeChallenge, setActiveChallenge] = useState<ChallengeWriteup | null>(null);
  const [teamOpen, setTeamOpen] = useState(false);

  const rawPoints = useMemo(
    () => CHALLENGES.reduce((sum, c) => sum + c.points, 0),
    []
  );
  const netPoints = rawPoints - CTF_META.hintPenalty;

  const categories = useMemo(() => {
    const present = new Set(CHALLENGES.map((c) => c.category));
    const ordered = CATEGORY_ORDER.filter((cat) => present.has(cat));
    const extras = Array.from(present).filter((cat) => !CATEGORY_ORDER.includes(cat)).sort();
    return ['All', ...ordered, ...extras];
  }, []);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return CHALLENGES.filter((ch) => {
      if (selectedCategory !== 'All' && ch.category !== selectedCategory) return false;
      if (!q) return true;
      return (
        ch.title.toLowerCase().includes(q) ||
        ch.category.toLowerCase().includes(q) ||
        ch.flag.toLowerCase().includes(q) ||
        ch.summary.toLowerCase().includes(q) ||
        ch.techniques.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [search, selectedCategory]);

  const grouped = useMemo(() => {
    const map = new Map<string, ChallengeWriteup[]>();
    for (const ch of filtered) {
      const list = map.get(ch.category) ?? [];
      list.push(ch);
      map.set(ch.category, list);
    }
    const orderedKeys = CATEGORY_ORDER.filter((k) => map.has(k));
    const extraKeys = Array.from(map.keys()).filter((k) => !CATEGORY_ORDER.includes(k)).sort();
    return [...orderedKeys, ...extraKeys].map((cat) => ({
      category: cat,
      items: map.get(cat)!,
    }));
  }, [filtered]);

  return (
    <>
      <header className="atlas-header">
        <div className="atlas-header-inner">
          {/* Top-left Brand Mark */}
          <div className="brand-mark">
            <div
              style={{
                width: 42,
                height: 42,
                borderRadius: '50%',
                background: 'linear-gradient(145deg, #35251c 0%, #1d140e 100%)',
                border: '1.5px solid #c69b48',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#f5ead2',
                boxShadow: '0 2px 8px rgba(34,23,15,0.25)',
              }}
            >
              <Compass size={22} />
            </div>
            <div>
              <h1 className="brand-title">{CTF_META.teamName}</h1>
              <div className="brand-sub">{CTF_META.event} · Cartographic Archive</div>
            </div>
          </div>

          {/* Scoreboard Stats + About Team */}
          <div className="scoreboard-strip">
            <div className="stat-plaque">
              <span className="stat-label">Solved</span>
              <span className="stat-value">{CHALLENGES.length}</span>
            </div>

            <div className="stat-plaque">
              <span className="stat-label">Total Points</span>
              <span className="stat-value">
                {netPoints.toLocaleString()}{' '}
                <span className="stat-hint-note">(-{CTF_META.hintPenalty} hint)</span>
              </span>
            </div>

            <div className="stat-plaque">
              <span className="stat-label">Rank</span>
              <span className="stat-value">#{CTF_META.rank}</span>
            </div>

            <button className="team-btn" onClick={() => setTeamOpen(true)}>
              <Users size={16} />
              About Team
            </button>
          </div>
        </div>
      </header>

      <main className="atlas-main">
        {/* Difficulty Legend Bar */}
        <section className="legend-bar" aria-label="Difficulty Legend">
          <div className="legend-items">
            <span
              className="font-display"
              style={{ fontSize: '0.78rem', letterSpacing: '0.09em', color: '#4c3928', fontWeight: 700 }}
            >
              CARTOGRAPHIC DEPTH:
            </span>
            <span className="legend-chip">
              <span className="legend-swatch swatch-easy" />
              Easy / Fast
            </span>
            <span className="legend-chip">
              <span className="legend-swatch swatch-medium" />
              Medium / Multi-Step
            </span>
            <span className="legend-chip">
              <span className="legend-swatch swatch-hard" />
              Hard / Multi-Stage
            </span>
          </div>
          <div style={{ fontSize: '0.88rem', color: '#5c4632' }}>
            Showing <strong>{filtered.length}</strong> of <strong>{CHALLENGES.length}</strong> dispatches
          </div>
        </section>

        {/* Search & Filter Bar */}
        <section className="controls-panel" aria-label="Search and Filter">
          <div className="search-row">
            <div className="search-input-wrap">
              <Search size={17} className="search-icon" />
              <input
                type="search"
                className="search-input"
                placeholder="Search by challenge name, category, flag, tag, or technique..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          </div>

          <div className="filter-pills">
            {categories.map((cat) => (
              <button
                key={cat}
                className={`filter-pill ${selectedCategory === cat ? 'active' : ''}`}
                onClick={() => setSelectedCategory(cat)}
              >
                {cat}
              </button>
            ))}
          </div>
        </section>

        {/* Category-Grouped Challenge Grid */}
        {grouped.length === 0 ? (
          <div
            style={{
              textAlign: 'center',
              padding: '3rem 1rem',
              background: 'rgba(244, 234, 213, 0.7)',
              border: '1px dashed #a87e34',
              borderRadius: '6px',
            }}
          >
            <p className="font-display" style={{ fontSize: '1.1rem', margin: 0 }}>
              No dispatches match your current compass bearing.
            </p>
          </div>
        ) : (
          grouped.map(({ category, items }) => {
            const catPts = items.reduce((s, c) => s + c.points, 0);
            return (
              <section key={category} className="category-section">
                <div className="category-heading-row">
                  <h2 className="category-title">{category}</h2>
                  <span className="category-meta">
                    {items.length} {items.length === 1 ? 'Challenge' : 'Challenges'} · {catPts} pts
                  </span>
                </div>

                <div className="challenge-grid">
                  {items.map((ch) => (
                    <button
                      key={ch.id}
                      className={`challenge-card card-${ch.difficulty}`}
                      onClick={() => setActiveChallenge(ch)}
                    >
                      <div>
                        <div className="card-top">
                          <h3 className="card-title">{ch.title}</h3>
                          <span className="card-pts">{ch.points} pts</span>
                        </div>
                        <p className="card-summary">{ch.summary}</p>
                      </div>
                      <div className="card-tags">
                        {ch.techniques.slice(0, 3).map((tech) => (
                          <span key={tech} className="card-tag">
                            {tech}
                          </span>
                        ))}
                      </div>
                    </button>
                  ))}
                </div>
              </section>
            );
          })
        )}
      </main>

      {/* Fixed Bottom-Left Interactive Compass */}
      <InteractiveCompass />

      {/* Fixed Bottom-Right Master Export Button */}
      <button
        className="master-pdf-btn"
        onClick={() => exportCompletePdf(CHALLENGES, CTF_META)}
        title="Download Complete 73-Challenge Writeup PDF"
      >
        <Download size={17} />
        Download Complete Writeup (PDF)
      </button>

      {/* Challenge Reader Modal */}
      <ChallengeReaderModal
        challenge={activeChallenge}
        onClose={() => setActiveChallenge(null)}
      />

      {/* Top-Right About Team Drawer */}
      <AboutTeamDrawer open={teamOpen} onClose={() => setTeamOpen(false)} />
    </>
  );
};

export default App;
