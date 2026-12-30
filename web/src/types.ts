export type Difficulty = 'easy' | 'medium' | 'hard';

export interface PipelineNode {
  label: string;
  detail?: string;
}

export interface ChallengeWriteup {
  id: string;
  slug: string;
  title: string;
  category: string;
  points: number;
  difficulty: Difficulty;
  flag: string;
  techniques: string[];
  summary: string;
  objective: string;
  triage: string;
  approach: string;
  keySteps: string[];
  codeSnippet?: string;
  takeaway: string;
  artifactUrl?: string;
  artifactLabel?: string;
  artifactFiles?: string[];
  pipeline: PipelineNode[];
  markdown: string;
}

export interface TeamMember {
  name: string;
  handle: string;
  githubUsername: string;
  githubUrl: string;
  degree: string;
  institution: string;
  projects: string[];
  hobbies: string[];
  motto: string;
}
