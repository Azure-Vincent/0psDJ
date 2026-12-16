import type { Skill } from '../../content/types';
import { useProgress } from '../state';
import { QuestionView } from './Assessment';
import { Markdown } from './Markdown';

// The Skills & drills tab: each core skill of a lesson is taught (why, method, one worked
// example), then practised with graded drills. Drill answers are saved like assessment answers.

function SkillCard({ skill, n, lessonId }: { skill: Skill; n: number; lessonId: string }) {
  const { progress } = useProgress();
  const done = skill.drills.filter((q) => progress.questions[q.id]?.correct).length;
  const all = done === skill.drills.length;
  return (
    <section className="card skill" id={`skill-${skill.id}`} aria-labelledby={`skill-${skill.id}-title`}>
      <div className="spread">
        <h2 id={`skill-${skill.id}-title`} className="skill-title"><span className="primer-num" aria-hidden>{n}</span>{skill.title}</h2>
        <span className={`badge ${all ? 'ok' : done ? 'accent' : ''}`}>{done} / {skill.drills.length} drills{all ? ' · mastered' : ''}</span>
      </div>
      <div className="skill-why"><Markdown text={skill.why} /></div>

      <h3>How to do it</h3>
      <Markdown text={skill.teach} />

      <h3>Worked example</h3>
      <div className="skill-example">
        <Markdown text={skill.example.problem} />
        <ol className="skill-steps">
          {skill.example.steps.map((s, i) => <li key={i}><Markdown text={s} /></li>)}
        </ol>
        <div className="skill-answer"><span className="primer-label">Answer</span><Markdown text={skill.example.answer} /></div>
      </div>

      <h3>Your turn</h3>
      <p className="small muted">Work each one out before you check it. The explanation appears once you get it right, or after a second try.</p>
      {skill.drills.map((q, i) => <QuestionView key={q.id} q={q} index={i} lessonId={lessonId} label="Drill" here={`lesson/${lessonId}/skills`} />)}
    </section>
  );
}

export function SkillsView({ skills, lessonId }: { skills: Skill[]; lessonId: string }) {
  const { progress } = useProgress();
  const drills = skills.flatMap((s) => s.drills);
  const done = drills.filter((q) => progress.questions[q.id]?.correct).length;
  const mastered = skills.filter((s) => s.drills.every((q) => progress.questions[q.id]?.correct)).length;
  return (
    <div>
      <div className="spread" style={{ marginBottom: 12 }}>
        <p className="muted" style={{ margin: 0 }}>The core skills of this subject, one at a time: why you need it, how to do it, a worked example, then drills.</p>
        <span className="badge accent">{mastered} / {skills.length} skills mastered · {done} / {drills.length} drills</span>
      </div>
      <nav aria-label="Skills in this lesson" className="skill-index">
        <ol>
          {skills.map((s) => {
            const ok = s.drills.every((q) => progress.questions[q.id]?.correct);
            return <li key={s.id}><a href={`#/lesson/${lessonId}/skills`} onClick={(e) => { e.preventDefault(); document.getElementById(`skill-${s.id}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' }); }}>{s.title}</a>{ok && <span className="badge ok" style={{ marginLeft: 6 }}>mastered</span>}</li>;
          })}
        </ol>
      </nav>
      {skills.map((s, i) => <SkillCard key={s.id} skill={s} n={i + 1} lessonId={lessonId} />)}
    </div>
  );
}
