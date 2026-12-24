"""Standalone, print-ready HTML report for a hunt session.

The template is self-contained: inline CSS, no scripts and no external assets, so a
downloaded report works offline and prints to PDF from any browser. Every value is
HTML-escaped by Jinja2 before it reaches the page.
"""

from __future__ import annotations

from jinja2 import Environment

from .models import HuntSession

_environment = Environment(autoescape=True)

_TEMPLATE = _environment.from_string(
    """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ session.title }} - GolekThreat report</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 20px; background: #f2f5f1; color: #17201b;
    font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
      Helvetica, Arial, sans-serif; }
  .page { max-width: 920px; margin: 0 auto; background: #ffffff; border: 1px solid #d8e0d6;
    border-radius: 14px; overflow: hidden; }
  header { padding: 28px 32px; background: #17201b; color: #ffffff; }
  .eyebrow { margin: 0 0 8px; font-size: 12px; font-weight: 800; letter-spacing: 0.12em;
    text-transform: uppercase; color: #b9d8c2; }
  h1 { margin: 0 0 16px; font-size: 26px; line-height: 1.25; overflow-wrap: anywhere; }
  .meta { display: flex; flex-wrap: wrap; gap: 8px 18px; font-size: 13px; color: #dce8df; }
  .meta span { overflow-wrap: anywhere; }
  section { padding: 22px 32px; border-top: 1px solid #e4eae2; }
  h2 { margin: 0 0 10px; font-size: 15px; letter-spacing: 0.04em; text-transform: uppercase;
    color: #2e7d50; }
  p { margin: 0 0 10px; color: #33403a; }
  p:last-child { margin-bottom: 0; }
  .pre { white-space: pre-wrap; overflow-wrap: anywhere; }
  .muted { color: #6b766f; }
  code { padding: 1px 6px; border-radius: 5px; background: #eef3ee; font-size: 13px;
    overflow-wrap: anywhere; }
  .mapping { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px; margin: 0; }
  .mapping div { padding: 10px 12px; border: 1px solid #e4eae2; border-radius: 9px; }
  .mapping dt { font-size: 11px; font-weight: 800; letter-spacing: 0.08em;
    text-transform: uppercase; color: #6b766f; }
  .mapping dd { margin: 3px 0 0; font-weight: 700; overflow-wrap: anywhere; }
  ol.steps { margin: 0; padding: 0; list-style: none; display: grid; gap: 12px;
    counter-reset: step; }
  ol.steps li { padding: 12px 14px; border: 1px solid #e4eae2; border-radius: 10px;
    background: #fbfcfb; counter-increment: step; }
  ol.steps li::before { content: "Step " counter(step); display: block; margin-bottom: 4px;
    font-size: 11px; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase;
    color: #6b766f; }
  .step-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .step-head strong { font-size: 16px; overflow-wrap: anywhere; }
  .badge { padding: 2px 8px; border-radius: 999px; background: #e2f0e6; color: #1e5c38;
    font-size: 11px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.05em; }
  .notes { margin-top: 8px; padding: 8px 10px; border-left: 3px solid #2e7d50;
    background: #eef6f0; border-radius: 0 7px 7px 0; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
  th { padding: 8px 10px; border-bottom: 2px solid #d8e0d6; text-align: left; font-size: 11px;
    letter-spacing: 0.06em; text-transform: uppercase; color: #6b766f; }
  td { padding: 9px 10px; border-bottom: 1px solid #e9eee7; vertical-align: top;
    overflow-wrap: anywhere; }
  td.pre { white-space: pre-wrap; }
  footer { padding: 16px 32px; border-top: 1px solid #e4eae2; background: #f8faf8;
    color: #6b766f; font-size: 12px; }
  @media print {
    body { padding: 0; background: #ffffff; font-size: 12px; }
    .page { max-width: none; border: 0; border-radius: 0; }
    header { padding: 20px 24px; }
    section { padding: 14px 24px; }
    footer { padding: 12px 24px; }
    ol.steps li, .mapping div, table { break-inside: avoid; }
    h2 { break-after: avoid; }
  }
</style>
</head>
<body>
<main class="page">
  <header>
    <p class="eyebrow">GolekThreat &middot; Threat hunt report</p>
    <h1>{{ session.title }}</h1>
    <div class="meta">
      <span>Status: {{ status }}</span>
      <span>Analyst: {{ session.analyst }}</span>
      <span>Started: {{ started_at }}</span>
      <span>Severity: {{ severity }}</span>
    </div>
  </header>
  <section>
    <h2>Executive summary</h2>
    <p>Threat hunt executed by <strong>{{ session.analyst }}</strong> against scope:
      <code>{{ session.scope }}</code>.</p>
    <p>Playbook: <strong>{{ session.playbook.title }}</strong>
      ({{ session.playbook.slug }}).</p>
  </section>
  <section>
    <h2>Hypothesis</h2>
    <p class="pre">{{ session.playbook.hypothesis }}</p>
  </section>
  <section>
    <h2>ATT&amp;CK mapping</h2>
    <dl class="mapping">
      <div><dt>Tactic</dt><dd>{{ session.playbook.tactic }}</dd></div>
      <div><dt>Technique</dt><dd>{{ session.playbook.technique_id }} -
        {{ session.playbook.technique }}</dd></div>
    </dl>
  </section>
  <section>
    <h2>Hunt steps</h2>
    {% if steps %}
    <ol class="steps">
      {% for step in steps %}
      <li>
        <div class="step-head">
          <strong>{{ step.title }}</strong>
          <span class="badge">{{ step.status }}</span>
        </div>
        <p class="pre muted">{{ step.instruction }}</p>
        {% if step.notes %}<p class="pre notes">
          <strong>Analyst notes:</strong> {{ step.notes }}</p>{% endif %}
      </li>
      {% endfor %}
    </ol>
    {% else %}
    <p class="muted">No steps recorded.</p>
    {% endif %}
  </section>
  <section>
    <h2>Evidence</h2>
    {% if evidence %}
    <table>
      <thead><tr><th>#</th><th>Title</th><th>Finding</th><th>Artifact reference</th></tr></thead>
      <tbody>
        {% for item in evidence %}
        <tr>
          <td>{{ loop.index }}</td>
          <td>{{ item.title }}</td>
          <td class="pre">{{ item.note }}</td>
          <td>{{ item.artifact_ref or "-" }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% else %}
    <p class="muted">No evidence recorded.</p>
    {% endif %}
  </section>
  <section>
    <h2>Expected evidence</h2>
    <p class="pre">{{ session.playbook.expected_evidence }}</p>
  </section>
  <section>
    <h2>False positive notes</h2>
    <p class="pre">{{ session.playbook.false_positives }}</p>
  </section>
  <section>
    <h2>Recommended actions</h2>
    <p class="pre">{{ session.playbook.response }}</p>
  </section>
  <footer>Generated by GolekThreat from hunt session #{{ session.id }}.</footer>
</main>
</body>
</html>
"""
)


def render_html_report(session: HuntSession) -> str:
    steps = [
        {
            "title": step.title,
            "instruction": step.instruction,
            "status": step.status.value.replace("_", " "),
            "notes": step.notes,
        }
        for step in sorted(session.steps, key=lambda item: item.position)
    ]
    evidence = [
        {"title": item.title, "note": item.note, "artifact_ref": item.artifact_ref}
        for item in session.evidence
    ]
    started_at = session.started_at.strftime("%Y-%m-%d %H:%M UTC") if session.started_at else "-"
    return _TEMPLATE.render(
        session=session,
        steps=steps,
        evidence=evidence,
        status=session.status.value,
        severity=session.playbook.severity.value,
        started_at=started_at,
    )
