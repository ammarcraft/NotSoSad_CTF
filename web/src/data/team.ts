import { TeamMember } from '../types';

export const TEAM_MEMBERS: TeamMember[] = [
  {
    name: 'Ammar',
    handle: '{ammarcraft}',
    githubUsername: 'ammarcraft',
    githubUrl: 'https://github.com/ammarcraft',
    degree: 'B.Tech Information Technology (Minor in Cybersecurity), 3rd Year',
    institution: 'G.H. Raisoni College of Engineering and Management (GHRCEM), Pune',
    projects: [
      { name: 'S.A.D', url: 'https://github.com/ammarcraft/S.A.D.' },
      { name: 'BurnAudit', url: 'https://github.com/ammarcraft/burnaudit' },
      { name: 'NightDaemon', url: 'https://github.com/ammarcraft/night-daemon' },
      { name: 'SeaQ', url: 'https://github.com/ammarcraft/SEAQ' },
    ],
    hobbies: [
      'Traveling (solo & group trips)',
      'Coding',
      'Cybersecurity & CTFs',
      'Music',
      'Gaming (priority: Minecraft)',
    ],
    motto: 'Charting the unseen channels beneath the noise.',
  },
  {
    name: 'Gulshan',
    handle: '{walker07}',
    githubUsername: 'gulshankyy2007',
    githubUrl: 'https://github.com/gulshankyy2007',
    degree: 'B.Tech Information Technology (Minor in Cybersecurity), 3rd Year',
    institution: 'G.H. Raisoni College of Engineering and Management (GHRCEM), Pune',
    projects: [
      { name: 'AFM#2', url: 'https://afm2.infinityfreeapp.com/?i=1' },
      { name: 'AfterClick', url: 'https://share.google/OFtpr7OUM6J39XU2U' },
      { name: 'TalentIQ', url: 'https://talentiq-api-ljen.onrender.com/' },
    ],
    hobbies: ['Music', 'Reading', 'Traveling', 'Coding'],
    motto: 'Every cipher leaves a seam if you trace the compass long enough.',
  },
];

export const CTF_META = {
  teamName: 'NotSoSad',
  event: 'Bypass CTF 2026–27',
  rank: 72,
  hintPenalty: 20,
  totalSolvedTarget: 73,
};
