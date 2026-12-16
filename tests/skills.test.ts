// Skills & drills: every lesson teaches its core skills with a worked example and graded drills.

import { describe, expect, it } from 'vitest';
import { CONCEPTS } from '../src/content/concepts';
import { ASSESSMENTS, LESSONS, getLesson } from '../src/content/lessons';
import { practiceBlocks } from '../src/content/practice';
import { ALL_SKILLS, SKILLS } from '../src/content/skills';
import type { Question, Skill } from '../src/content/types';
import { gradeQuestion } from '../src/learning/grading';

const TABS = new Set(['what', 'internals', 'skills', 'visualize', 'deploy', 'config', 'operate', 'troubleshoot']);
const assessmentQuestions = Object.values(ASSESSMENTS).flatMap((a) => a.questions);
const fences = (t: string) => (t.match(/```/g) ?? []).length % 2;

/** The answer a learner would give to be marked correct, for kinds with a fixed key. */
function rightAnswer(q: Question): unknown {
  switch (q.kind) {
    case 'single': return q.options.findIndex((o) => o.correct);
    case 'multi': return q.options.flatMap((o, i) => (o.correct ? [i] : []));
    case 'order': return q.items;
    case 'text': return typeof q.accept[0] === 'string' ? q.accept[0] : undefined;
    default: return undefined;
  }
}

describe('skills & drills', () => {
  it('every lesson has skills', () => {
    for (const L of LESSONS) expect(SKILLS[L.id]?.length ?? 0, `${L.id} has no skills`).toBeGreaterThanOrEqual(3);
    for (const id of Object.keys(SKILLS)) expect(getLesson(id), `skills for unknown lesson ${id}`).toBeDefined();
  });

  it('skill and drill ids are unique and do not clash with assessment questions', () => {
    const skillIds = ALL_SKILLS.map((s) => s.id);
    expect(new Set(skillIds).size).toBe(skillIds.length);
    const ids = [...ALL_SKILLS.flatMap((s) => s.drills.map((q) => q.id)), ...assessmentQuestions.map((q) => q.id)];
    expect(new Set(ids).size, 'duplicate question ids (answers are saved by id)').toBe(ids.length);
  });

  describe.each(Object.entries(SKILLS))('%s', (lessonId, skills: Skill[]) => {
    it.each(skills.map((s) => [s.id, s] as const))('%s is complete', (_id, s) => {
      expect(s.id.startsWith(`${lessonId}-`), `${s.id} should start with "${lessonId}-"`).toBe(true);
      expect(s.title.length).toBeGreaterThan(10);
      expect(s.why.trim().length).toBeGreaterThan(40);
      expect(s.teach.trim().length).toBeGreaterThan(200);
      expect(s.example.problem.trim().length).toBeGreaterThan(20);
      expect(s.example.steps.length).toBeGreaterThanOrEqual(3);
      expect(s.example.answer.trim().length).toBeGreaterThan(10);
      expect(s.drills.length).toBeGreaterThanOrEqual(3);
      for (const t of [s.why, s.teach, s.example.problem, ...s.example.steps, s.example.answer]) {
        expect(fences(t), `unbalanced code fence in ${s.id}`).toBe(0);
        expect(practiceBlocks(t).length, `${s.id}: practice blocks belong in lesson text, drills here`).toBe(0);
      }
    });

    it.each(skills.flatMap((s) => s.drills.map((q) => [q.id, s, q] as const)))('%s is a valid, answerable drill', (_id, s, q) => {
      expect(q.id.startsWith(`${s.id}-`), `${q.id} should start with "${s.id}-"`).toBe(true);
      expect(q.explanation.trim().length).toBeGreaterThan(20);
      expect(q.concepts.length).toBeGreaterThan(0);
      for (const c of q.concepts) expect(CONCEPTS[c], `${q.id}: unknown concept ${c}`).toBeDefined();
      expect(q.learn?.length ?? 0, `${q.id} has no learn links`).toBeGreaterThan(0);
      for (const r of q.learn ?? []) {
        const [head, id, sec] = r.split('/');
        expect(head === 'lesson' && getLesson(id) !== undefined && TABS.has(sec), `${q.id} → ${r}`).toBe(true);
        if (sec === 'operate') expect(getLesson(id)?.guide, `${q.id} → ${r}: no Operate tab`).toBeDefined();
        if (sec === 'skills') expect(SKILLS[id]?.length, `${q.id} → ${r}: no Skills tab`).toBeGreaterThan(0);
      }
      if (q.kind === 'single') expect(q.options.filter((o) => o.correct).length, `${q.id}: exactly one correct option`).toBe(1);
      if (q.kind === 'single' || q.kind === 'multi') {
        expect(q.options.length).toBeGreaterThanOrEqual(2);
        expect(q.options.some((o) => o.correct)).toBe(true);
        // A wrong option should say why it is wrong: that is where the teaching happens.
        for (const o of q.options) if (!o.correct) expect(o.misconception?.trim().length ?? 0, `${q.id}: "${o.text}" needs a misconception`).toBeGreaterThan(10);
        expect(new Set(q.options.map((o) => o.text)).size, `${q.id}: duplicate options`).toBe(q.options.length);
      }
      if (q.kind === 'order') expect(q.items.length).toBeGreaterThanOrEqual(3);
      if (q.kind === 'text') expect(q.accept.length).toBeGreaterThan(0);
      // A case-sensitive answer must really reject the wrong case.
      if (q.kind === 'text' && q.caseSensitive && typeof q.accept[0] === 'string') {
        const flipped = q.accept[0].replace(/[a-zA-Z]/g, (c) => (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()));
        expect(gradeQuestion(q, flipped).correct, `${q.id}: case-sensitive but accepts "${flipped}"`).toBe(false);
      }
      // The key is self-consistent: the intended answer grades as correct.
      const a = rightAnswer(q);
      if (a !== undefined) expect(gradeQuestion(q, a).correct, `${q.id}: its own answer is not accepted`).toBe(true);
      // Not a copy of a graded assessment question.
      expect(assessmentQuestions.some((x) => x.prompt.trim() === q.prompt.trim()), `${q.id} copies an assessment question`).toBe(false);
    });
  });
});
