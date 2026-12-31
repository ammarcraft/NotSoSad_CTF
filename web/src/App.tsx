import React, { Suspense, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import { Compass, Download, Music, Search, Users, VolumeX } from 'lucide-react';
import { MusicMode, startAmbientMusic, stopAmbientMusic } from './utils/audioEngine';
import { CHALLENGES } from './data/challenges';
import { CTF_META } from './data/team';
import { ChallengeWriteup } from './types';
import { InteractiveCompass } from './components/InteractiveCompass';
import { HeaderOcean } from './components/HeaderOcean';

const AboutTeamDrawer = React.lazy(() =>
  import('./components/AboutTeamDrawer').then((m) => ({ default: m.AboutTeamDrawer }))
);
const ChallengeReaderModal = React.lazy(() =>
  import('./components/ChallengeReaderModal').then((m) => ({ default: m.ChallengeReaderModal }))
);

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
  const [exportingAll, setExportingAll] = useState(false);
  const [musicMode, setMusicMode] = useState<MusicMode>('off');
  const musicOn = musicMode !== 'off';
  const [isScrolled, setIsScrolled] = useState(false);

  const toggleMusic = async () => {
    if (musicOn) {
      stopAmbientMusic();
      setMusicMode('off');
    } else {
      const mode = await startAmbientMusic();
      setMusicMode(mode);
    }
  };
  const [popoverOpen, setPopoverOpen] = useState(false);
  const [hoveredCat, setHoveredCat] = useState<string | null>(null);
  const [isTouchDevice, setIsTouchDevice] = useState(false);
  const headerRef = useRef<HTMLElement | null>(null);
  const searchWrapRef = useRef<HTMLDivElement | null>(null);
  const hoverTimerRef = useRef<number | null>(null);

  useEffect(() => {
    const mq = window.matchMedia?.('(hover: none) and (pointer: coarse), (max-width: 768px)');
    const syncTouch = () => setIsTouchDevice(Boolean(mq?.matches));
    syncTouch();
    mq?.addEventListener?.('change', syncTouch);
    return () => mq?.removeEventListener?.('change', syncTouch);
  }, []);

  useEffect(() => {
    const headerEl = headerRef.current;
    if (!headerEl) return;
    const syncHeaderHeight = () => {
      if (window.innerWidth <= 768) {
        document.documentElement.style.setProperty(
          '--mobile-header-h',
          `${Math.ceil(headerEl.getBoundingClientRect().height)}px`
        );
      } else {
        document.documentElement.style.removeProperty('--mobile-header-h');
      }
    };
    syncHeaderHeight();
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(syncHeaderHeight);
      ro.observe(headerEl);
    }
    window.addEventListener('resize', syncHeaderHeight, { passive: true });
    return () => {
      ro?.disconnect();
      window.removeEventListener('resize', syncHeaderHeight);
    };
  }, []);

  const openCatPreview = (cat: string) => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    setHoveredCat(cat);
  };

  const scheduleClearPreview = () => {
    if (hoverTimerRef.current !== null) window.clearTimeout(hoverTimerRef.current);
    hoverTimerRef.current = window.setTimeout(() => {
      setHoveredCat(null);
      hoverTimerRef.current = null;
    }, 130);
  };

  const challengesByCat = useMemo(() => {
    const map = new Map<string, ChallengeWriteup[]>();
    for (const ch of CHALLENGES) {
      const list = map.get(ch.category) ?? [];
      list.push(ch);
      map.set(ch.category, list);
    }
    return map;
  }, []);

  useEffect(() => {
    let tick = false;
    const onScroll = () => {
      if (tick) return;
      tick = true;
      window.requestAnimationFrame(() => {
        const next = window.scrollY > 110;
        setIsScrolled((prev) => (prev === next ? prev : next));
        tick = false;
      });
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const onClickOutside = (e: MouseEvent) => {
      if (searchWrapRef.current && !searchWrapRef.current.contains(e.target as Node)) {
        setPopoverOpen(false);
        setHoveredCat(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setPopoverOpen(false);
        setHoveredCat(null);
      }
    };
    document.addEventListener('mousedown', onClickOutside);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onClickOutside);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, []);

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

  const deferredSearch = useDeferredValue(search);

  const filtered = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    return CHALLENGES.filter((ch) => {
      if (selectedCategory !== 'All' && ch.category !== selectedCategory) return false;
      if (!q) return true;
      return (
        ch.title.toLowerCase().includes(q) ||
        ch.category.toLowerCase().includes(q) ||
        ch.flag.toLowerCase().includes(q) ||
        ch.description.toLowerCase().includes(q) ||
        ch.overview.toLowerCase().includes(q) ||
        ch.techniques.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [deferredSearch, selectedCategory]);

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
      <header className="atlas-header" ref={headerRef}>
        <HeaderOcean />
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

            <button
              type="button"
              onClick={toggleMusic}
              className={`music-toggle-btn ${musicOn ? 'is-playing' : ''}`}
              title={
                musicMode === 'mp3'
                  ? 'Playing ambient soundtrack (click to mute)'
                  : musicMode === 'synth'
                    ? 'Playing maritime synth fallback (click to mute)'
                    : 'Play ambient music'
              }
              aria-label={musicOn ? 'Mute background music' : 'Play background music'}
              aria-pressed={musicOn}
            >
              {musicOn ? <Music size={17} /> : <VolumeX size={17} />}
            </button>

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

        {/* Sticky Curvy Search Bar & Scroll-Aware Category Popover */}
        <section className="controls-panel" aria-label="Search and Filter">
          <div className={`sticky-search-bar ${isScrolled ? 'is-scrolled' : ''}`} ref={searchWrapRef}>
            <div className="search-input-wrap">
              <Search size={17} className="search-icon" />
              <input
                type="search"
                className="search-input curvy-search-input"
                placeholder="Search by challenge name, category, flag, tag, or technique..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onFocus={() => {
                  if (isScrolled) setPopoverOpen(true);
                }}
                onClick={() => {
                  if (isScrolled) setPopoverOpen(true);
                }}
              />
            </div>

            {isScrolled && popoverOpen && (
              <div
                className="category-popover"
                role="menu"
                aria-label="Filter by category"
                onMouseLeave={scheduleClearPreview}
              >
                <div className="category-popover-pills">
                  {categories.map((cat) => {
                    const catItems = cat === 'All' ? [] : challengesByCat.get(cat) ?? [];
                    const isHovered = hoveredCat === cat && catItems.length > 0;
                    return (
                      <div
                        key={cat}
                        className="popover-pill-anchor"
                        onMouseEnter={() => openCatPreview(cat)}
                        onMouseLeave={scheduleClearPreview}
                      >
                        <button
                          type="button"
                          role="menuitem"
                          className={`filter-pill ${selectedCategory === cat ? 'active' : ''} ${hoveredCat === cat ? 'is-hovered' : ''}`}
                          onFocus={() => {
                            if (!isTouchDevice) openCatPreview(cat);
                          }}
                          onClick={() => {
                            if (isTouchDevice && cat !== 'All' && catItems.length > 0 && hoveredCat !== cat) {
                              openCatPreview(cat);
                              return;
                            }
                            setSelectedCategory(cat);
                            setPopoverOpen(false);
                            setHoveredCat(null);
                          }}
                        >
                          {cat}
                        </button>

                        {!isTouchDevice && isHovered && (
                          <div
                            className="pill-dropdown"
                            role="menu"
                            aria-label={`${cat} challenges`}
                            onMouseEnter={() => openCatPreview(cat)}
                          >
                            {catItems.map((ch) => (
                              <button
                                key={ch.id}
                                type="button"
                                role="menuitem"
                                className="popover-challenge-item"
                                onClick={() => {
                                  setActiveChallenge(ch);
                                  setPopoverOpen(false);
                                  setHoveredCat(null);
                                }}
                              >
                                <span className="popover-item-title">{ch.title}</span>
                                <span className="popover-item-pts">{ch.points} PTS</span>
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>

                {isTouchDevice && hoveredCat && hoveredCat !== 'All' && (challengesByCat.get(hoveredCat)?.length ?? 0) > 0 && (
                  <div
                    className="pill-dropdown pill-dropdown--touch"
                    role="menu"
                    aria-label={`${hoveredCat} challenges`}
                  >
                    <button
                      type="button"
                      role="menuitem"
                      className="popover-challenge-item popover-filter-all"
                      onClick={() => {
                        setSelectedCategory(hoveredCat);
                        setPopoverOpen(false);
                        setHoveredCat(null);
                      }}
                    >
                      <span className="popover-item-title">Filter: {hoveredCat}</span>
                      <span className="popover-item-pts">{challengesByCat.get(hoveredCat)!.length}</span>
                    </button>
                    {challengesByCat.get(hoveredCat)!.map((ch) => (
                      <button
                        key={ch.id}
                        type="button"
                        role="menuitem"
                        className="popover-challenge-item"
                        onClick={() => {
                          setActiveChallenge(ch);
                          setPopoverOpen(false);
                          setHoveredCat(null);
                        }}
                      >
                        <span className="popover-item-title">{ch.title}</span>
                        <span className="popover-item-pts">{ch.points} PTS</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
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
                      <div className="card-top">
                        <h3 className="card-title">{ch.title}</h3>
                        <span className="card-pts">{ch.points} PTS</span>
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
        disabled={exportingAll}
        onClick={async () => {
          setExportingAll(true);
          try {
            const { exportCompletePdf } = await import('./utils/pdfExport');
            await exportCompletePdf(CHALLENGES, CTF_META);
          } finally {
            setExportingAll(false);
          }
        }}
        title="Download Complete 73-Challenge Writeup PDF"
      >
        <Download size={17} />
        {exportingAll ? 'Rendering Parchment PDF…' : 'Download Complete Writeup (PDF)'}
      </button>

      {/* Lazy-Loaded Challenge Reader Modal */}
      <Suspense fallback={null}>
        <ChallengeReaderModal
          challenge={activeChallenge}
          onClose={() => setActiveChallenge(null)}
        />
      </Suspense>

      {/* Lazy-Loaded About Team Scroll Modal */}
      <Suspense fallback={null}>
        <AboutTeamDrawer open={teamOpen} onClose={() => setTeamOpen(false)} sfxMuted={!musicOn} />
      </Suspense>
    </>
  );
};

export default App;
