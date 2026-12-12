import * as React from 'react';

// Surfaces follow Argo CD's own palette per theme (.theme-light / .theme-dark
// wrap the whole UI). Allowed traffic is a quiet gray: what needs attention
// carries the color.
const CSS = `
.cal { padding: 20px 24px 48px; font-size: 13px; line-height: 1.4; }
.theme-light .cal { color: #495763; --card: #fff; --border: #dee6eb; --line: #eef2f4; --muted: #6d7f8b; --hover: #f5f7f8; --input: #fff; --allowed: #7a8c99; --staged: #a86a00; --denied: #cf3f4a; }
.theme-dark .cal { color: #dee6eb; --card: #1e1f23; --border: #3a3d44; --line: #2a2c31; --muted: #8fa4b1; --hover: #26282d; --input: #26282d; --allowed: #7f919e; --staged: #f4c030; --denied: #f07c84; }
.cal-head { display: flex; align-items: center; gap: 12px; margin-bottom: 14px; }
.cal-head h3 { font-size: 20px; font-weight: 600; margin: 0; }
.cal-head h3 i { color: #ee8b3a; margin-right: 6px; }
.cal-muted { color: var(--muted); font-size: 12px; }
.cal-nowrap { white-space: nowrap; }
.cal-card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 14px; }
.cal-scroll { overflow-x: auto; }
.cal-empty { padding: 48px 24px; text-align: center; color: var(--muted); }
.cal-error, .cal-notice { border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; margin-bottom: 12px; font-size: 12px; background: var(--card); }
.cal-error { border-color: var(--denied); color: var(--denied); }
.cal-link { color: #0DADEA; text-decoration: none; }
.cal-link:hover { text-decoration: underline; }

.cal-toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 10px 12px; margin-bottom: 14px; }
.cal-seg { display: inline-flex; background: var(--card); border: 1px solid var(--border); border-radius: 6px; overflow: hidden; }
.cal-seg button { background: none; border: 0; color: inherit; padding: 6px 12px; cursor: pointer; font-size: 12px; }
.cal-seg button + button { border-left: 1px solid var(--border); }
.cal-seg .cal-seg--on { background: rgba(13,173,234,.16); font-weight: 600; }
.cal-chips { display: inline-flex; flex-wrap: wrap; gap: 6px; }
.cal-chip { display: inline-flex; align-items: center; gap: 6px; height: 28px; border: 1px solid var(--border); background: var(--card); color: inherit; border-radius: 14px; padding: 0 11px; cursor: pointer; font-size: 12px; }
.cal-chip:hover, .cal-btn:hover { border-color: #0DADEA; }
.cal-chip--on { border-color: #0DADEA; background: rgba(13,173,234,.16); }
.cal .cal-input { background: var(--input) !important; color: inherit !important; border: 1px solid var(--border) !important; border-radius: 6px !important; padding: 0 10px !important; height: 30px !important; font-size: 12px !important; margin: 0 !important; width: 240px !important; box-shadow: none !important; }
.cal-switch { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); cursor: pointer; }
.cal-btn { display: inline-flex; align-items: center; height: 28px; background: var(--input); color: inherit; border: 1px solid var(--border); border-radius: 6px; padding: 0 10px; cursor: pointer; font-size: 12px; }
.cal-btn:disabled { opacity: .5; }
.cal-more { margin: 10px 14px; }
.cal button:focus-visible, .cal-node:focus-visible rect, .cal-edge:focus-visible .cal-edge__label rect { outline: 2px solid #0DADEA; outline-offset: 1px; }

.cal-mark { display: inline-flex; align-items: center; justify-content: center; width: 15px; height: 15px; border-radius: 50%; border: 1.5px solid; font-size: 8px; flex: none; vertical-align: -2px; }
.cal-mark--allowed { color: var(--allowed); }
.cal-mark--staged { color: var(--staged); }
.cal-mark--denied { color: var(--denied); }

.cal-map { position: relative; }
.cal-map__scroll { overflow: auto; max-height: 70vh; }
.cal-map svg { display: block; margin: 0 auto; }
.cal-line--allowed { stroke: var(--allowed); fill: none; }
.cal-line--staged { stroke: var(--staged); fill: none; stroke-dasharray: 2 5; stroke-linecap: round; }
.cal-line--denied { stroke: var(--denied); fill: none; stroke-dasharray: 8 5; }
.cal-stroke--allowed { stroke: var(--border); }
.cal-stroke--staged { stroke: var(--staged); }
.cal-stroke--denied { stroke: var(--denied); }
.cal-fill--allowed { fill: var(--allowed); }
.cal-fill--staged { fill: var(--staged); }
.cal-fill--denied { fill: var(--denied); }
.cal-edge, .cal-node { cursor: pointer; outline: none; transition: opacity .12s; }
.cal-dim { opacity: .18; }
.cal-edge__hit { stroke: transparent; stroke-width: 16; fill: none; }
.cal-edge__label rect { fill: var(--card); stroke-width: 1; }
.cal-edge__label text { font-size: 10.5px; fill: currentColor; font-variant-numeric: tabular-nums; }
.cal-edge__label .cal-edge__mark { font-size: 10px; font-weight: 700; }
.cal-edge__label .cal-edge__mark.cal-fill--denied { fill: var(--denied); }
.cal-edge__label .cal-edge__mark.cal-fill--staged { fill: var(--staged); }
.cal-node rect { fill: var(--hover); stroke: var(--border); stroke-width: 1; }
.cal-node:hover rect { stroke: #0DADEA; }
.cal-node--on rect { stroke: #0DADEA; stroke-width: 2; }
.cal-node--public rect, .cal-node--private rect, .cal-node--host rect, .cal-node--networkset rect { fill: var(--card); stroke-dasharray: 4 3; }
.cal-node__body { display: flex; align-items: center; gap: 10px; height: 56px; padding: 0 12px; box-sizing: border-box; color: inherit; }
.cal-node__body > .fa { color: var(--muted); font-size: 15px; }
.cal-node__body > .cal-node__open { color: var(--staged); font-size: 11px; }
.cal-node__text { min-width: 0; flex: 1; }
.cal-node__name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cal-node__sub { color: var(--muted); font-size: 11px; }
.cal-tip { position: absolute; z-index: 5; pointer-events: none; width: max-content; max-width: 250px; background: var(--card); border: 1px solid var(--border); border-radius: 6px; box-shadow: 0 4px 14px rgba(0,0,0,.2); padding: 8px 10px; font-size: 12px; }
.cal-legend { display: flex; flex-wrap: wrap; gap: 6px 18px; padding: 10px 16px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
.cal-legend span { display: inline-flex; align-items: center; gap: 6px; }

.cal-detail__head { display: flex; align-items: center; gap: 14px; padding: 12px 14px; }
.cal-detail__head h4 { margin: 0; font-size: 14px; font-weight: 600; }
.cal-table { width: 100%; border-collapse: collapse; color: inherit; }
.cal-table thead th { text-align: left; font-weight: 600; color: var(--muted); font-size: 11px; padding: 8px 12px; border-bottom: 1px solid var(--border); white-space: nowrap; }
.cal-table td { padding: 9px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
.cal-table tbody tr:last-child td { border-bottom: 0; }
.cal-table tbody tr:hover { background: var(--hover); }
.cal-table .cal-right { text-align: right; font-variant-numeric: tabular-nums; }
.cal-decision { font-size: 12px; min-width: 260px; }
.cal-matrix { width: auto; }
.cal-matrix tbody th { text-align: left; padding: 6px 12px; white-space: nowrap; font-weight: 600; border-bottom: 1px solid var(--line); position: sticky; left: 0; background: var(--card); }
.cal-matrix td { padding: 4px 8px; }
.cal-name { background: none; border: 0; padding: 0; color: inherit; font: inherit; cursor: pointer; }
.cal-name:hover { color: #0DADEA; }
.cal-cell { display: flex; align-items: center; gap: 6px; background: none; border: 1px solid var(--border); color: inherit; border-radius: 5px; padding: 3px 8px; margin: 2px 0; cursor: pointer; font-size: 12px; font-variant-numeric: tabular-nums; }
.cal-cell--denied { border-color: var(--denied); }
.cal-cell--staged { border-color: var(--staged); }
.cal-cluster { display: inline-flex; align-items: center; gap: 8px; margin: 0; }
.cal .cal-cluster select { height: 30px; background: var(--input); color: inherit; border: 1px solid var(--border); border-radius: 6px; padding: 0 8px; font-size: 12px; font-weight: 600; max-width: 260px; }
.cal-cell--open { border-style: dashed; color: var(--muted); cursor: default; }
.cal-warn { color: var(--staged); }
.cal-tag { border: 1px solid var(--staged); color: var(--staged); border-radius: 4px; padding: 0 5px; font-size: 11px; margin-left: 4px; }
.cal-row { cursor: pointer; }
.cal-row > td:first-child { width: 14px; padding-right: 0; font-size: 10px; color: var(--muted); }
.cal .cal-table tbody tr.cal-row__detail, .cal .cal-table tbody tr.cal-row__detail tr:hover { background: none; }
.cal-row__detail > td { padding-bottom: 18px; }
.cal h5 { font-size: 12px; font-weight: 600; margin: 10px 0 6px; }
.cal p { margin: 0 0 8px; }
.cal-split { display: grid; grid-template-columns: minmax(240px, 2fr) minmax(320px, 3fr); gap: 32px; }
.cal-list { margin: 0 0 10px; padding: 0; list-style: none; }
.cal-list li { margin: 0 0 4px; }
.cal-suggest { min-width: 0; max-width: 760px; }
.cal-suggest .cal-toolbar { margin: 10px 0; }
.cal-yaml { background: var(--hover); color: inherit; border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px; margin: 0; font-size: 12px; line-height: 1.5; max-height: 420px; overflow: auto; white-space: pre; }
.cal-rules { margin-bottom: 10px; }
.cal--panel { padding: 0 0 24px; }
`;

export function Styles() {
  return <style>{CSS}</style>;
}
