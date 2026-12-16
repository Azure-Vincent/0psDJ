import type { Section } from '../content/types';

/** The tabs of a lesson page, in order. */
export const SECTIONS: Section[] = [
  { id: 'what', title: 'What is it?', short: 'Overview' },
  { id: 'internals', title: 'How it works' },
  { id: 'skills', title: 'Skills & drills', short: 'Skills' },
  { id: 'visualize', title: 'Visualize' },
  { id: 'deploy', title: 'Deploy' },
  { id: 'config', title: 'Configuration', short: 'Config' },
  { id: 'operate', title: 'Operate & recover', short: 'Operate' },
  { id: 'troubleshoot', title: 'Troubleshooting', short: 'Troubleshoot' },
  { id: 'assess', title: 'Assessment' },
];

/**
 * The tabs a lesson needs to have opened to count as complete. Skills & drills is left out on
 * purpose: it was added later, and counting it would mark lessons learners have finished as
 * unfinished. Its own progress (drills answered correctly) is shown on the tab.
 */
export const COMPLETION_SECTIONS: Section[] = SECTIONS.filter((s) => s.id !== 'skills');
