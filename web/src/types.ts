export type Difficulty = 'easy' | 'medium' | 'hard';

export interface PipelineNode {
  label: string;
  detail?: string;
}

export interface ScriptEntry {
  filename?: string;
  language: string;
  content: string;
}

export interface ScreenshotEntry {
  src: string;
  caption: string;
}

export interface StepItem {
  title: string;
  explanation: string;
  script?: ScriptEntry;
  screenshots?: ScreenshotEntry[];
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
  description: string;
  overview: string;
  mechanism: string;
  steps: StepItem[];
  takeaway: string;
  artifactUrl?: string;
  artifactLabel?: string;
  artifactFiles?: string[];
  noArtifact?: boolean;
  pipeline: PipelineNode[];
  markdown: string;
}

export interface ProjectLink {
  name: string;
  url: string;
}

export interface TeamMember {
  name: string;
  handle: string;
  githubUsername: string;
  githubUrl: string;
  degree: string;
  institution: string;
  projects: ProjectLink[];
  hobbies: string[];
  motto: string;
}
