window.__ModuleLoader__.load({
  id: 'dsh-armament',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useCallback, useEffect, useRef, useState } = React

    const CSS = `
.ds-ha-root { height: 100%; min-height: 100%; overflow: auto; box-sizing: border-box; padding: 24px 28px 64px; color: var(--dsw-alias-label-primary); background: var(--dsw-alias-bg-base); font-size: 13px; line-height: 1.5; -webkit-font-smoothing: antialiased; }
.ds-ha-inner { max-width: 1200px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
.ds-ha-head { display: flex; flex-direction: column; gap: 12px; }
.ds-ha-head-top { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 16px; width: 100%; }
.ds-ha-title { margin: 0; font-size: 22px; font-weight: 650; letter-spacing: -0.2px; line-height: 1.25; }
.ds-ha-sub { margin: 5px 0 0; color: var(--dsw-alias-label-tertiary); font-size: 12px; }
.ds-ha-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; width: 100%; }
.ds-ha-tabs { position: sticky; top: 0; z-index: 20; display: flex; align-items: center; gap: 2px; overflow-x: auto; padding: 4px 0 0; margin: -4px 0 -2px; border-bottom: 1px solid var(--dsw-alias-border-l1); background: var(--dsw-alias-bg-base); scrollbar-width: none; }
.ds-ha-tabs::-webkit-scrollbar { display: none; }
.ds-ha-tab { position: relative; flex: none; display: inline-flex; align-items: center; gap: 6px; height: 38px; padding: 0 14px; margin-bottom: -1px; border: 0; border-bottom: 2px solid transparent; border-radius: 8px 8px 0 0; background: transparent; color: var(--dsw-alias-label-secondary); font: inherit; font-size: 13px; font-weight: 500; white-space: nowrap; cursor: pointer; transition: color .12s ease, background-color .12s ease, border-color .12s ease; }
.ds-ha-tab:hover { color: var(--dsw-alias-label-primary); background: var(--dsw-alias-interactive-bg-hover); }
.ds-ha-tab:focus-visible { outline: 2px solid var(--dsw-alias-state-business-primary); outline-offset: -2px; }
.ds-ha-tab.is-active { color: var(--dsw-alias-state-business-primary); border-bottom-color: var(--dsw-alias-state-business-primary); font-weight: 650; }
.ds-ha-tab-badge { display: inline-flex; align-items: center; justify-content: center; min-width: 17px; height: 17px; box-sizing: border-box; padding: 0 5px; border-radius: 999px; background: var(--dsw-alias-bg-layer-3); color: var(--dsw-alias-label-secondary); font-size: 10.5px; font-weight: 600; line-height: 1; font-variant-numeric: tabular-nums; }
.ds-ha-tab.is-active .ds-ha-tab-badge { background: color-mix(in srgb, var(--dsw-alias-state-business-primary) 15%, transparent); color: var(--dsw-alias-state-business-primary); }
.ds-ha-tab-badge.is-warn { background: color-mix(in srgb, var(--dsw-alias-state-warn-label) 16%, transparent); color: var(--dsw-alias-state-warn-label); }
.ds-ha-tab-badge.is-danger { background: color-mix(in srgb, var(--dsw-alias-state-error-primary) 14%, transparent); color: var(--dsw-alias-state-error-primary); }
.ds-ha-tab-badge.is-ok { background: color-mix(in srgb, var(--dsw-alias-state-success-primary) 14%, transparent); color: var(--dsw-alias-state-success-primary); }
.ds-ha-tabpanel { display: flex; flex-direction: column; gap: 16px; min-width: 0; outline: none; }
.ds-ha-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.ds-ha-select, .ds-ha-btn { height: 32px; box-sizing: border-box; border-radius: 9px; border: 0.5px solid var(--dsw-alias-border-l4); background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-primary); font-size: 12px; padding: 0 12px; }
.ds-ha-select { max-width: 390px; }
.ds-ha-target-picker { position: relative; max-width: 430px; }
.ds-ha-target-trigger { display: inline-flex; align-items: center; justify-content: space-between; gap: 10px; max-width: 430px; min-width: 150px; cursor: pointer; text-align: left; font-family: inherit; }
.ds-ha-target-trigger:hover { background: var(--dsw-alias-interactive-bg-hover); }
.ds-ha-target-trigger:disabled { opacity: .55; cursor: default; }
.ds-ha-target-trigger-label { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ds-ha-target-trigger-caret { flex: none; color: var(--dsw-alias-label-tertiary); font-size: 10px; line-height: 1; }
.ds-ha-target-menu { position: absolute; right: 0; top: calc(100% + 6px); z-index: 30; min-width: min(390px, calc(100vw - 32px)); max-width: min(520px, calc(100vw - 32px)); max-height: 320px; overflow: auto; box-sizing: border-box; padding: 6px; display: flex; flex-direction: column; gap: 2px; border-radius: 12px; border: 0.5px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-layer-1); box-shadow: 0 14px 36px rgba(0, 0, 0, 0.18); }
.ds-ha-target-row { display: flex; align-items: center; gap: 4px; min-width: 0; border-radius: 8px; }
.ds-ha-target-row:hover, .ds-ha-target-row.is-active { background: var(--dsw-alias-interactive-bg-hover); }
.ds-ha-target-choice { flex: 1; min-width: 0; border: 0; background: transparent; color: var(--dsw-alias-label-primary); font: inherit; font-size: 12px; line-height: 1.45; text-align: left; padding: 8px 6px 8px 10px; border-radius: 8px; cursor: pointer; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ds-ha-target-row.is-active .ds-ha-target-choice { font-weight: 600; }
.ds-ha-target-choice:focus-visible, .ds-ha-target-delete:focus-visible, .ds-ha-target-trigger:focus-visible { outline: 2px solid var(--dsw-alias-state-business-primary); outline-offset: -2px; }
.ds-ha-target-delete { flex: none; width: 28px; height: 28px; margin-right: 2px; border: 0; border-radius: 7px; background: transparent; color: var(--dsw-alias-state-error-primary, #d64545); font: inherit; font-size: 17px; font-weight: 700; line-height: 1; display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }
.ds-ha-target-delete:hover { background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #d64545) 14%, transparent); }
.ds-ha-target-delete:disabled { opacity: 0.45; cursor: default; }
.ds-ha-target-menubar { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 3px 6px 6px; border-bottom: 0.5px solid var(--dsw-alias-border-l1); margin-bottom: 2px; }
.ds-ha-target-menucount { font-size: 11px; color: var(--dsw-alias-label-tertiary); white-space: nowrap; }
.ds-ha-target-menuactions { display: flex; align-items: center; gap: 6px; }
.ds-ha-target-link { border: 0; background: transparent; color: var(--dsw-alias-label-secondary); font: inherit; font-size: 11px; cursor: pointer; padding: 2px 4px; border-radius: 5px; white-space: nowrap; }
.ds-ha-target-link:hover { background: var(--dsw-alias-interactive-bg-hover); color: var(--dsw-alias-label-primary); }
.ds-ha-target-bulkdel { border: 0; border-radius: 6px; background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #d64545) 12%, transparent); color: var(--dsw-alias-state-error-primary, #d64545); font: inherit; font-size: 11px; font-weight: 600; padding: 3px 7px; cursor: pointer; white-space: nowrap; }
.ds-ha-target-bulkdel:hover { background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #d64545) 20%, transparent); }
.ds-ha-target-bulkdel:disabled { opacity: 0.45; cursor: default; }
.ds-ha-target-checkbox { flex: none; margin: 0 2px 0 6px; width: 14px; height: 14px; accent-color: var(--dsw-alias-state-error-primary, #d64545); cursor: pointer; }
.ds-ha-target-row.is-bulk-selected { background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #d64545) 8%, transparent); }
.ds-ha-target-notice { padding: 8px 12px; border-radius: 9px; background: var(--dsw-alias-bg-layer-2); border: 0.5px solid var(--dsw-alias-border-l1); color: var(--dsw-alias-label-secondary); font-size: 12px; line-height: 1.5; word-break: break-word; }
.ds-ha-delete-list { margin: 0; padding: 8px 10px; max-height: 180px; overflow: auto; border-radius: 8px; background: var(--dsw-alias-bg-layer-2); border: 0.5px solid var(--dsw-alias-border-l1); display: flex; flex-direction: column; gap: 4px; }
.ds-ha-delete-list-item { font-size: 12px; color: var(--dsw-alias-label-primary); word-break: break-all; }
.ds-ha-modal.is-delete-target { width: min(460px, 100%); }
.ds-ha-modal.is-campaign { width: min(460px, 100%); }
.ds-ha-delete-text { margin: 0; font-size: 13px; line-height: 1.65; color: var(--dsw-alias-label-secondary); word-break: break-word; }
.ds-ha-delete-name { color: var(--dsw-alias-label-primary); font-weight: 600; }
.ds-ha-delete-note { margin-top: 8px; font-size: 12px; line-height: 1.6; color: var(--dsw-alias-label-tertiary); }
.ds-ha-delete-error { margin-top: 12px; padding: 9px 11px; border-radius: 8px; background: color-mix(in srgb, var(--dsw-alias-state-error-primary) 10%, transparent); color: var(--dsw-alias-state-error-primary); font-size: 12px; line-height: 1.5; white-space: pre-wrap; word-break: break-word; }
.ds-ha-delete-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 16px; padding-top: 12px; border-top: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-delete-cancel { height: 32px; padding: 0 14px; }
.ds-ha-btn-danger { height: 32px; box-sizing: border-box; border: 0; border-radius: 8px; background: var(--dsw-alias-state-error-primary, #d64545); color: #fff; font: inherit; font-size: 12.5px; font-weight: 600; padding: 0 14px; white-space: nowrap; cursor: pointer; }
.ds-ha-btn-danger:hover { opacity: 0.9; }
.ds-ha-btn-danger:disabled { opacity: 0.55; cursor: default; }
.ds-ha-btn { cursor: pointer; padding: 0 14px; font-weight: 500; }
.ds-ha-btn:hover { background: var(--dsw-alias-interactive-bg-hover); }
.ds-ha-btn:disabled { opacity: 0.5; cursor: default; }
.ds-ha-status-inline { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--dsw-alias-label-secondary); white-space: nowrap; }
.ds-ha-status-inline.ok { color: var(--dsw-alias-state-success-primary); }
.ds-ha-status-inline.err { color: var(--dsw-alias-state-error-primary); }
.ds-ha-refreshed { color: var(--dsw-alias-label-tertiary); font-size: 11px; font-variant-numeric: tabular-nums; white-space: nowrap; }
.ds-ha-update { display: inline-flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 8px 10px; min-height: 32px; padding: 5px 8px 5px 12px; box-sizing: border-box; border: 0.5px solid var(--dsw-alias-border-l2); border-radius: 10px; background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-secondary); font-size: 12px; }
.ds-ha-update-versions { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; font-variant-numeric: tabular-nums; }
.ds-ha-update-versions strong { color: var(--dsw-alias-label-primary); font-weight: 600; }
.ds-ha-update-arrow { color: var(--dsw-alias-label-tertiary); }
.ds-ha-update-new { color: var(--dsw-alias-state-business-primary); font-weight: 600; }
.ds-ha-update-note { color: var(--dsw-alias-label-tertiary); font-size: 11px; white-space: nowrap; }
.ds-ha-update-err { color: var(--dsw-alias-state-error-primary); font-size: 11px; max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ds-ha-update-btn { height: 24px; box-sizing: border-box; border: 0.5px solid var(--dsw-alias-border-l4); border-radius: 7px; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-primary); font-size: 11.5px; font-weight: 500; padding: 0 10px; cursor: pointer; white-space: nowrap; }
.ds-ha-update-btn:hover { background: var(--dsw-alias-interactive-bg-hover); }
.ds-ha-update-btn.primary { border-color: transparent; background: var(--dsw-alias-state-business-primary); color: #fff; }
.ds-ha-update-btn.primary:hover { opacity: 0.9; background: var(--dsw-alias-state-business-primary); }
.ds-ha-update-btn:disabled { opacity: 0.55; cursor: default; }
.ds-ha-modal.is-update { width: min(600px, 100%); }
.ds-ha-update-hero { display: flex; align-items: center; justify-content: space-between; gap: 14px; margin-top: 14px; padding: 14px 18px; border-radius: 12px; background: var(--dsw-alias-bg-layer-2); border: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-update-hero-side { min-width: 0; }
.ds-ha-update-hero-side.right { text-align: right; }
.ds-ha-update-hero-label { font-size: 11px; color: var(--dsw-alias-label-tertiary); margin-bottom: 3px; }
.ds-ha-update-hero-num { font-size: 20px; font-weight: 650; line-height: 1.2; font-variant-numeric: tabular-nums; letter-spacing: -0.2px; }
.ds-ha-update-hero-num.is-new { color: var(--dsw-alias-state-business-primary); }
.ds-ha-update-hero-arrow { color: var(--dsw-alias-label-tertiary); font-size: 18px; flex: none; }
.ds-ha-update-meta { margin-top: 9px; display: flex; flex-wrap: wrap; gap: 4px 12px; font-size: 11px; color: var(--dsw-alias-label-tertiary); }
.ds-ha-update-block { margin-top: 14px; }
.ds-ha-update-block-head { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; margin-bottom: 5px; }
.ds-ha-update-block-title { font-size: 11px; color: var(--dsw-alias-label-tertiary); }
.ds-ha-update-release-title { font-size: 12.5px; font-weight: 600; color: var(--dsw-alias-label-primary); margin-bottom: 5px; word-break: break-word; }
.ds-ha-update-link { color: var(--dsw-alias-state-business-primary); font-size: 11px; text-decoration: none; white-space: nowrap; flex: none; }
.ds-ha-update-link:hover { text-decoration: underline; }
.ds-ha-update-list { margin: 0; padding-left: 18px; color: var(--dsw-alias-label-secondary); font-size: 12.5px; line-height: 1.65; word-break: break-word; }
.ds-ha-update-list li + li { margin-top: 4px; }
.ds-ha-update-list.is-check { list-style: none; padding-left: 0; }
.ds-ha-update-list.is-check li { position: relative; padding-left: 20px; }
.ds-ha-update-list.is-check li::before { content: '✓'; position: absolute; left: 0; top: 0; color: var(--dsw-alias-state-success-primary); font-size: 11px; font-weight: 700; }
.ds-ha-update-banner { display: flex; align-items: flex-start; gap: 10px; padding: 11px 13px; border-radius: 10px; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-secondary); font-size: 12.5px; line-height: 1.6; margin-top: 14px; }
.ds-ha-update-banner.ok { color: var(--dsw-alias-state-success-primary); }
.ds-ha-update-banner.err { color: var(--dsw-alias-state-error-primary); }
.ds-ha-update-banner.info { color: var(--dsw-alias-label-secondary); }
.ds-ha-update-banner-text { min-width: 0; word-break: break-word; }
.ds-ha-update-banner-sub { margin-top: 3px; color: var(--dsw-alias-label-tertiary); font-size: 11.5px; line-height: 1.55; }
.ds-ha-update-done-dot { width: 22px; height: 22px; border-radius: 50%; background: color-mix(in srgb, var(--dsw-alias-state-success-primary) 16%, transparent); color: var(--dsw-alias-state-success-primary); display: inline-flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700; flex: none; margin-top: 1px; }
.ds-ha-update-progress { margin-top: 14px; padding: 13px 14px; border-radius: 10px; background: var(--dsw-alias-bg-layer-2); border: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-update-progress-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; font-size: 12px; color: var(--dsw-alias-label-secondary); margin-bottom: 8px; }
.ds-ha-update-progress-pct { font-weight: 600; color: var(--dsw-alias-label-primary); font-variant-numeric: tabular-nums; flex: none; }
.ds-ha-update-progress-track { height: 6px; border-radius: 3px; background: var(--dsw-alias-bg-layer-3); overflow: hidden; }
.ds-ha-update-progress-fill { height: 100%; border-radius: 3px; background: var(--dsw-alias-state-business-primary); transition: width 0.25s ease; }
.ds-ha-update-spinner { width: 17px; height: 17px; border-radius: 50%; border: 2px solid var(--dsw-alias-bg-layer-3); border-top-color: var(--dsw-alias-state-business-primary); animation: ds-ha-spin 0.8s linear infinite; flex: none; margin-top: 1px; }
@keyframes ds-ha-spin { to { transform: rotate(360deg); } }
.ds-ha-update-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 16px; padding-top: 12px; border-top: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-update-actions-note { margin-right: auto; color: var(--dsw-alias-label-tertiary); font-size: 11px; min-width: 0; }
.ds-ha-upgrade-btn { height: 32px; box-sizing: border-box; border-radius: 8px; border: 0.5px solid var(--dsw-alias-border-l4); background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-primary); font-size: 12.5px; font-weight: 500; padding: 0 14px; cursor: pointer; white-space: nowrap; }
.ds-ha-upgrade-btn:hover { background: var(--dsw-alias-interactive-bg-hover); }
.ds-ha-upgrade-btn.primary { border-color: transparent; background: var(--dsw-alias-state-business-primary); color: #fff; }
.ds-ha-upgrade-btn.primary:hover { opacity: 0.9; background: var(--dsw-alias-state-business-primary); }
.ds-ha-upgrade-btn:disabled { opacity: 0.55; cursor: default; }
.ds-ha-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; flex: none; background: var(--dsw-alias-label-dimmed); }
.ds-ha-dot.is-online { background: var(--dsw-alias-state-success-primary); }
.ds-ha-dot.is-offline { background: var(--dsw-alias-label-dimmed); }
.ds-ha-panel { border: 0.5px solid var(--dsw-alias-border-l2); border-radius: 14px; background: var(--dsw-alias-bg-layer-1); padding: 16px 18px; min-width: 0; }
.ds-ha-panel-head { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px 14px; margin-bottom: 12px; }
.ds-ha-panel-heading { display: flex; align-items: baseline; flex-wrap: wrap; gap: 8px; min-width: 0; }
.ds-ha-panel-title { margin: 0; font-size: 14px; font-weight: 600; letter-spacing: 0.1px; }
.ds-ha-panel-meta { color: var(--dsw-alias-label-tertiary); font-size: 11px; }
.ds-ha-sev-filter { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: -2px 0 12px; }
.ds-ha-sev-chip { --sev-color: var(--dsw-alias-label-tertiary); display: inline-flex; align-items: center; gap: 5px; height: 25px; box-sizing: border-box; padding: 0 9px; border-radius: 999px; border: 0.5px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-secondary); font: inherit; font-size: 11.5px; font-weight: 500; line-height: 1; white-space: nowrap; cursor: pointer; transition: background-color .12s ease, border-color .12s ease, color .12s ease; }
.ds-ha-sev-chip:hover { background: var(--dsw-alias-interactive-bg-hover); color: var(--dsw-alias-label-primary); }
.ds-ha-sev-chip:focus-visible { outline: 2px solid var(--dsw-alias-state-business-primary); outline-offset: 1px; }
.ds-ha-sev-chip.sev-critical { --sev-color: var(--dsw-alias-state-error-primary); }
.ds-ha-sev-chip.sev-high { --sev-color: #d96b2b; }
.ds-ha-sev-chip.sev-medium { --sev-color: #c69318; }
.ds-ha-sev-chip.sev-low { --sev-color: var(--dsw-alias-state-business-primary); }
.ds-ha-sev-chip.sev-other { --sev-color: var(--dsw-alias-label-tertiary); }
.ds-ha-sev-dot { width: 6px; height: 6px; border-radius: 50%; flex: none; background: var(--sev-color); }
.ds-ha-sev-count { font-size: 10.5px; font-weight: 500; font-variant-numeric: tabular-nums; color: var(--dsw-alias-label-tertiary); }
.ds-ha-sev-chip:not(.sev-all).is-active { color: var(--sev-color); background: color-mix(in srgb, var(--sev-color) 12%, var(--dsw-alias-bg-layer-1)); border-color: color-mix(in srgb, var(--sev-color) 45%, transparent); font-weight: 600; }
.ds-ha-sev-chip:not(.sev-all).is-active .ds-ha-sev-count { color: var(--sev-color); opacity: .8; }
.ds-ha-sev-chip.sev-all.is-active { color: var(--dsw-alias-state-business-primary); background: color-mix(in srgb, var(--dsw-alias-state-business-primary) 12%, var(--dsw-alias-bg-layer-1)); border-color: color-mix(in srgb, var(--dsw-alias-state-business-primary) 45%, transparent); font-weight: 600; }
.ds-ha-sev-chip.sev-all.is-active .ds-ha-sev-count { color: var(--dsw-alias-state-business-primary); opacity: .8; }
.ds-ha-sev-chip.is-zero:not(.is-active) { opacity: .55; }
.ds-ha-dsh-workers { display: flex; flex-direction: column; gap: 8px; }
.ds-ha-dsh-worker { display: flex; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 10px; background: var(--dsw-alias-bg-layer-2); border-left: 2px solid var(--dsw-alias-state-business-primary); min-width: 0; }
.ds-ha-dsh-spinner { width: 9px; height: 9px; border-radius: 50%; flex: none; background: var(--dsw-alias-state-business-primary); box-shadow: 0 0 0 3px color-mix(in srgb, var(--dsw-alias-state-business-primary) 18%, transparent); animation: ds-ha-pulse 1.4s ease-in-out infinite; }
@keyframes ds-ha-pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.35; } }
.ds-ha-dsh-worker-main { min-width: 0; flex: 1; }
.ds-ha-dsh-worker-title { font-size: 12.5px; font-weight: 600; color: var(--dsw-alias-label-primary); word-break: break-word; }
.ds-ha-dsh-worker-sub { margin-top: 2px; color: var(--dsw-alias-label-tertiary); font-size: 11px; word-break: break-word; }
.ds-ha-notice { display: flex; align-items: flex-start; gap: 10px; padding: 12px 16px; border-radius: 12px; background: var(--dsw-alias-bg-layer-1); border: 0.5px solid var(--dsw-alias-border-l2); }
.ds-ha-notice-dot { width: 7px; height: 7px; border-radius: 50%; flex: none; margin-top: 5px; background: var(--dsw-alias-state-business-primary); }
.ds-ha-notice.danger .ds-ha-notice-dot { background: var(--dsw-alias-state-error-primary); }
.ds-ha-notice.warn .ds-ha-notice-dot { background: var(--dsw-alias-state-warn-label); }
.ds-ha-notice.ok .ds-ha-notice-dot { background: var(--dsw-alias-state-success-primary); }
.ds-ha-notice-body { flex: 1; min-width: 0; }
.ds-ha-notice-title { font-size: 13px; font-weight: 600; }
.ds-ha-notice-detail { margin-top: 2px; font-size: 12px; color: var(--dsw-alias-label-secondary); white-space: pre-wrap; word-break: break-word; }
.ds-ha-notice-hint { color: var(--dsw-alias-label-tertiary); font-size: 11px; white-space: nowrap; flex: none; margin-top: 1px; }
.ds-ha-notice-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 9px; }
.ds-ha-campaign { display: flex; flex-direction: column; gap: 10px; }
.ds-ha-campaign-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.ds-ha-campaign-metrics { display: flex; flex-wrap: wrap; gap: 4px 16px; font-size: 12px; color: var(--dsw-alias-label-secondary); }
.ds-ha-campaign-metrics strong { color: var(--dsw-alias-label-primary); font-weight: 600; }
.ds-ha-campaign-hint { font-size: 12px; color: var(--dsw-alias-label-tertiary); line-height: 1.5; word-break: break-word; }
.ds-ha-campaign-warning { padding: 8px 11px; border-radius: 8px; font-size: 12px; line-height: 1.55; background: color-mix(in srgb, var(--dsw-alias-state-warn-label) 12%, transparent); color: var(--dsw-alias-state-warn-label); word-break: break-word; }
.ds-ha-campaign-warning.danger { background: color-mix(in srgb, var(--dsw-alias-state-error-primary) 10%, transparent); color: var(--dsw-alias-state-error-primary); }
.ds-ha-campaign-error { margin-top: 8px; padding: 8px 11px; border-radius: 8px; background: color-mix(in srgb, var(--dsw-alias-state-error-primary) 10%, transparent); color: var(--dsw-alias-state-error-primary); font-size: 12px; line-height: 1.5; word-break: break-word; }
.ds-ha-campaign-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.ds-ha-btn.is-primary { background: var(--dsw-alias-state-business-primary); border-color: var(--dsw-alias-state-business-primary); color: #fff; }
.ds-ha-btn.is-primary:hover { opacity: 0.9; background: var(--dsw-alias-state-business-primary); }
.ds-ha-btn.is-danger { color: var(--dsw-alias-state-error-primary); border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary) 45%, transparent); }
.ds-ha-btn.is-primary.is-danger { background: var(--dsw-alias-state-error-primary); border-color: var(--dsw-alias-state-error-primary); color: #fff; }
.ds-ha-blockers { display: flex; flex-direction: column; gap: 8px; }
.ds-ha-blocker { display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px; border-radius: 10px; background: var(--dsw-alias-bg-layer-2); border-left: 2px solid var(--dsw-alias-state-warn-label); min-width: 0; }
.ds-ha-blocker.danger { border-left-color: var(--dsw-alias-state-error-primary); }
.ds-ha-blocker-main { flex: 1; min-width: 0; }
.ds-ha-blocker-title { font-size: 12.5px; font-weight: 600; color: var(--dsw-alias-label-primary); word-break: break-word; }
.ds-ha-blocker-detail { margin-top: 2px; font-size: 11.5px; color: var(--dsw-alias-label-secondary); line-height: 1.5; word-break: break-word; }
.ds-ha-stats { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border: 0.5px solid var(--dsw-alias-border-l2); border-radius: 14px; background: var(--dsw-alias-bg-layer-1); overflow: hidden; }
.ds-ha-stat { padding: 13px 18px; min-width: 0; }
.ds-ha-stat + .ds-ha-stat { border-left: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-stat-label { font-size: 11px; color: var(--dsw-alias-label-tertiary); }
.ds-ha-stat-row { display: flex; align-items: baseline; gap: 8px; margin-top: 2px; min-width: 0; }
.ds-ha-stat-value { font-size: 24px; font-weight: 650; line-height: 1.15; letter-spacing: -0.3px; flex: none; }
.ds-ha-stat-sub { color: var(--dsw-alias-label-secondary); font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 0; }
.ds-ha-main { display: grid; grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr); gap: 16px; align-items: start; }
.ds-ha-col { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.ds-ha-feed, .ds-ha-list { display: flex; flex-direction: column; }
.ds-ha-feed-row, .ds-ha-row { padding: 9px 0; border-bottom: 0.5px solid var(--dsw-alias-border-l1); min-width: 0; }
.ds-ha-feed-row:first-child, .ds-ha-row:first-child { padding-top: 0; }
.ds-ha-feed-row:last-child, .ds-ha-row:last-child { padding-bottom: 0; border-bottom: none; }
button.ds-ha-feed-row { display: block; width: 100%; box-sizing: border-box; text-align: left; font: inherit; color: inherit; background: transparent; border: 0; border-bottom: 0.5px solid var(--dsw-alias-border-l1); cursor: pointer; }
button.ds-ha-feed-row:hover .ds-ha-feed-text { color: var(--dsw-alias-label-primary); }
button.ds-ha-feed-row:focus-visible { outline: 2px solid var(--dsw-alias-state-business-primary); outline-offset: 2px; border-radius: 6px; }
.ds-ha-modal.is-event { width: min(640px, 100%); }
.ds-ha-event-intent-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 6px; }
.ds-ha-detail-block .ds-ha-detail-grid { margin-top: 10px; }
.ds-ha-finding-row { display: block; width: 100%; box-sizing: border-box; text-align: left; font: inherit; color: inherit; background: transparent; border: 0; border-bottom: 0.5px solid var(--dsw-alias-border-l1); padding: 9px 0; cursor: pointer; }
.ds-ha-finding-row:first-child { padding-top: 0; }
.ds-ha-finding-row:last-child { border-bottom: none; padding-bottom: 0; }
.ds-ha-finding-row:hover .ds-ha-row-title { color: var(--dsw-alias-state-business-primary); }
.ds-ha-finding-more { display: block; width: 100%; box-sizing: border-box; margin-top: 9px; padding: 9px 0 0; border: 0; border-top: 0.5px solid var(--dsw-alias-border-l1); background: transparent; color: var(--dsw-alias-state-business-primary); font: inherit; font-size: 11.5px; text-align: center; cursor: pointer; }
.ds-ha-finding-more:hover { text-decoration: underline; }
.ds-ha-finding-more:focus-visible { outline: 2px solid var(--dsw-alias-state-business-primary); outline-offset: 2px; border-radius: 6px; }
.ds-ha-finding-empty { padding: 10px 0 2px; text-align: center; }
.ds-ha-feed-meta { display: flex; align-items: center; gap: 6px; margin-bottom: 3px; }
.ds-ha-feed-time { color: var(--dsw-alias-label-tertiary); font-size: 11px; font-variant-numeric: tabular-nums; white-space: nowrap; }
.ds-ha-feed-kind { color: var(--dsw-alias-label-tertiary); font-size: 11px; }
.ds-ha-feed-text { color: var(--dsw-alias-label-secondary); font-size: 12px; word-break: break-word; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
.ds-ha-row-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
.ds-ha-row-title { font-size: 13px; font-weight: 500; color: var(--dsw-alias-label-primary); word-break: break-word; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
.ds-ha-row-sub { color: var(--dsw-alias-label-secondary); font-size: 12px; margin-top: 3px; word-break: break-word; line-height: 1.45; }
.ds-ha-row-sub.dim { color: var(--dsw-alias-label-tertiary); font-size: 11px; }
.ds-ha-tag { display: inline-flex; align-items: center; height: 20px; padding: 0 7px; border-radius: 5px; font-size: 11px; white-space: nowrap; background: var(--dsw-alias-bg-layer-3); color: var(--dsw-alias-label-secondary); flex: none; }
.ds-ha-tag.danger { color: var(--dsw-alias-state-error-primary); }
.ds-ha-tag.warn { color: var(--dsw-alias-state-warn-label); }
.ds-ha-tag.ok { color: var(--dsw-alias-state-success-primary); }
.ds-ha-tag.info { color: var(--dsw-alias-state-business-primary); }
.ds-ha-pill-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.ds-ha-pill { display: inline-flex; align-items: center; height: 22px; padding: 0 8px; border-radius: 999px; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-secondary); font-size: 11px; white-space: nowrap; }
.ds-ha-pill.ok { color: var(--dsw-alias-state-success-primary); }
.ds-ha-meta-line { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; color: var(--dsw-alias-label-tertiary); font-size: 11px; }
.ds-ha-intent-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.ds-ha-intent-id { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10.5px; color: var(--dsw-alias-label-tertiary); }
.ds-ha-progress { height: 4px; border-radius: 2px; background: var(--dsw-alias-bg-layer-3); overflow: hidden; margin-top: 7px; }
.ds-ha-progress-bar { height: 100%; background: var(--dsw-alias-state-business-primary); }
.ds-ha-progress-bar.warn { background: var(--dsw-alias-state-warn-label); }
.ds-ha-progress-bar.danger { background: var(--dsw-alias-state-error-primary); }
.ds-ha-cover-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); padding-bottom: 10px; margin-bottom: 4px; border-bottom: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-cover-cell { text-align: center; min-width: 0; }
.ds-ha-cover-num { font-weight: 600; font-size: 18px; line-height: 1.2; }
.ds-ha-cover-label { color: var(--dsw-alias-label-tertiary); font-size: 11px; margin-top: 2px; }
.ds-ha-timeline-row { display: flex; gap: 10px; padding: 7px 0; border-bottom: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-timeline-row:first-child { padding-top: 0; }
.ds-ha-timeline-row:last-child { border-bottom: none; padding-bottom: 0; }
.ds-ha-timeline-ts { color: var(--dsw-alias-label-tertiary); font-size: 11px; flex: none; width: 78px; padding-top: 1px; font-variant-numeric: tabular-nums; white-space: nowrap; }
.ds-ha-timeline-text { color: var(--dsw-alias-label-secondary); font-size: 12px; word-break: break-word; line-height: 1.5; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
.ds-ha-empty { color: var(--dsw-alias-label-tertiary); font-size: 12px; padding: 6px 0; }
.ds-ha-unbound { max-width: 640px; margin: 24px auto 0; width: 100%; padding: 26px 28px; box-sizing: border-box; }
.ds-ha-unbound-title { font-size: 15px; font-weight: 600; margin-bottom: 6px; }
.ds-ha-unbound-desc { color: var(--dsw-alias-label-secondary); font-size: 12.5px; line-height: 1.7; }
.ds-ha-error { border: 0.5px solid var(--dsw-alias-state-error-primary); border-radius: 12px; padding: 14px 16px; background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-primary); }
.ds-ha-error-title { font-weight: 600; margin-bottom: 4px; }
.ds-ha-error-detail { color: var(--dsw-alias-label-secondary); font-size: 12px; white-space: pre-wrap; word-break: break-word; }
.ds-ha-modal-mask { position: fixed; inset: 0; z-index: 100; background: rgba(15, 23, 42, 0.38); display: flex; align-items: center; justify-content: center; padding: 28px; box-sizing: border-box; }
.ds-ha-modal { width: min(720px, 100%); max-height: min(84vh, 760px); overflow: auto; box-sizing: border-box; background: var(--dsw-alias-bg-layer-1); border: 0.5px solid var(--dsw-alias-border-l2); border-radius: 16px; box-shadow: 0 20px 60px rgba(0, 0, 0, 0.24); padding: 20px 22px; color: var(--dsw-alias-label-primary); }
.ds-ha-modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; }
.ds-ha-modal-heading { min-width: 0; }
.ds-ha-modal-tags { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; margin-bottom: 6px; }
.ds-ha-modal-title { margin: 0; font-size: 16px; font-weight: 620; line-height: 1.45; word-break: break-word; }
.ds-ha-modal-close { border: 0; background: transparent; color: var(--dsw-alias-label-tertiary); font-size: 20px; line-height: 1; padding: 2px 6px; border-radius: 6px; cursor: pointer; flex: none; }
.ds-ha-modal-close:hover { background: var(--dsw-alias-interactive-bg-hover); color: var(--dsw-alias-label-primary); }
.ds-ha-modal-body { margin-top: 14px; }
.ds-ha-modal-section-label { font-size: 11px; color: var(--dsw-alias-label-tertiary); margin-bottom: 4px; }
.ds-ha-modal-summary { margin: 0; font-size: 13px; line-height: 1.65; color: var(--dsw-alias-label-secondary); white-space: pre-wrap; word-break: break-word; }
.ds-ha-detail-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 18px; margin-top: 14px; padding-top: 12px; border-top: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-detail-item { min-width: 0; }
.ds-ha-detail-label { font-size: 11px; color: var(--dsw-alias-label-tertiary); }
.ds-ha-detail-value { font-size: 12px; color: var(--dsw-alias-label-primary); margin-top: 1px; word-break: break-word; white-space: pre-wrap; }
.ds-ha-detail-block { margin-top: 12px; padding-top: 10px; border-top: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-detail-block ul { margin: 4px 0 0; padding-left: 18px; color: var(--dsw-alias-label-secondary); font-size: 12px; line-height: 1.6; }
.ds-ha-detail-block p { margin: 0; color: var(--dsw-alias-label-secondary); font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; }
.ds-ha-modal-foot { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-top: 16px; padding-top: 12px; border-top: 0.5px solid var(--dsw-alias-border-l1); }
.ds-ha-btn-ghost { height: 28px; border-radius: 8px; border: 0.5px solid var(--dsw-alias-border-l4); background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-secondary); font-size: 12px; padding: 0 12px; cursor: pointer; flex: none; }
.ds-ha-btn-ghost:hover { background: var(--dsw-alias-interactive-bg-hover); }
.ds-ha-modal.is-rubric { width: min(880px, 100%); }
.ds-ha-form-input, .ds-ha-form-textarea { width: 100%; box-sizing: border-box; border: 0.5px solid var(--dsw-alias-border-l4); border-radius: 8px; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-primary); font: inherit; font-size: 12px; padding: 7px 9px; }
.ds-ha-form-input:focus, .ds-ha-form-textarea:focus { outline: 2px solid var(--dsw-alias-state-business-primary); outline-offset: -1px; }
.ds-ha-form-textarea { min-height: 96px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; line-height: 1.55; }
.ds-ha-rubric-items { margin-top: 8px; max-height: 260px; overflow: auto; padding-right: 2px; }
.ds-ha-rubric-item { border: 0.5px solid var(--dsw-alias-border-l1); border-radius: 10px; padding: 10px; margin-top: 8px; background: var(--dsw-alias-bg-layer-2); }
.ds-ha-rubric-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; margin-top: 8px; }
.ds-ha-rubric-grid > label { display: flex; flex-direction: column; gap: 3px; font-size: 11px; color: var(--dsw-alias-label-tertiary); }
.ds-ha-grade-card { margin-top: 8px; padding: 11px 13px; border: 0.5px solid var(--dsw-alias-border-l2); border-radius: 12px; background: var(--dsw-alias-bg-layer-2); }
@media (max-width: 720px) {
  .ds-ha-rubric-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.ds-ha-loading { padding: 40px 0; text-align: center; color: var(--dsw-alias-label-tertiary); }
.ds-ha-next-action { color: var(--dsw-alias-label-tertiary); font-size: 11px; padding: 0 2px; }
@media (max-width: 1000px) {
  .ds-ha-main { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 720px) {
  .ds-ha-stats { grid-template-columns: minmax(0, 1fr); }
  .ds-ha-stat + .ds-ha-stat { border-left: none; border-top: 0.5px solid var(--dsw-alias-border-l1); }
  .ds-ha-detail-grid { grid-template-columns: minmax(0, 1fr); }
  .ds-ha-modal-mask { padding: 14px; }
}
@media (max-width: 480px) {
  .ds-ha-root { padding: 16px 14px 48px; }
}
`

    function transportRequest(path, options) {
      const transport = window.__DSH_TRANSPORT__
      if (transport && typeof transport.fetch === 'function') {
        return transport.fetch(path.replace(/^\//, ''), options || {})
      }
      return window.fetch(path, Object.assign({ credentials: 'same-origin' }, options || {}))
    }

    async function readJsonResponse(response) {
      const text = await response.text()
      let data = {}
      try { data = text ? JSON.parse(text) : {} } catch (error) { data = { message: text } }
      if (!response.ok) {
        const message = (data && (data.message || data.error)) || ('HTTP ' + response.status)
        const error = new Error(message)
        error.status = response.status
        error.code = data && data.error
        throw error
      }
      return data
    }

    async function getJson(path) {
      let response
      try {
        response = await transportRequest(path, { method: 'GET', headers: { accept: 'application/json' } })
      } catch (error) {
        response = await window.fetch(path, { method: 'GET', credentials: 'same-origin', headers: { accept: 'application/json' } })
      }
      return readJsonResponse(response)
    }

    async function postJson(path, body) {
      const options = {
        method: 'POST',
        headers: { accept: 'application/json', 'content-type': 'application/json' },
        body: JSON.stringify(body || {}),
      }
      let response
      try {
        response = await transportRequest(path, options)
      } catch (error) {
        response = await window.fetch(path, Object.assign({ credentials: 'same-origin' }, options))
      }
      return readJsonResponse(response)
    }

    function downloadJsonFile(filename, data) {
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    }

    function emptyRubricItem() {
      return { code: '', title: '', criteria: '', score_min: 0, score_max: 0, severity: 'medium', notes: '' }
    }

    function pad2(value) {
      return String(value).padStart(2, '0')
    }

    function localDateKey(value) {
      const d = value instanceof Date ? value : new Date(value)
      if (Number.isNaN(d.getTime())) return ''
      return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate())
    }

    function fmtShortDateTime(value) {
      if (!value) return ''
      const d = new Date(value)
      if (Number.isNaN(d.getTime())) return String(value)
      return pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes())
    }

    function timelineStamp(e) {
      if (e && e.ts_iso) {
        const d = new Date(e.ts_iso)
        if (!Number.isNaN(d.getTime())) {
          if (localDateKey(d) === localDateKey(new Date())) return pad2(d.getHours()) + ':' + pad2(d.getMinutes())
          return fmtShortDateTime(e.ts_iso)
        }
      }
      return (e && e.ts) || ''
    }

    function fmtFullDateTime(value) {
      if (!value) return ''
      const d = new Date(value)
      if (Number.isNaN(d.getTime())) return String(value)
      return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds())
    }

    function eventKey(e) {
      return [e && e.ts_iso, e && e.ts, e && e.kind, e && e.actor, e && e.text].join('|')
    }

    function cleanEventText(e) {
      const actor = String((e && e.actor) || '')
      let txt = String((e && e.text) || '')
      if (actor && txt.startsWith(actor)) txt = txt.slice(actor.length).trim()
      return txt
    }

    function intentCode(summary) {
      const m = String(summary || '').trim().match(/^(I\d+)\b/i)
      return m ? m[1].toUpperCase() : ''
    }

    function findIntentForEvent(e, intents) {
      const list = Array.isArray(intents) ? intents : []
      const txt = cleanEventText(e)
      const direct = txt.match(/intent-[a-z0-9]+/i)
      if (direct) {
        const hit = list.find(i => i.id === direct[0] || i.id.startsWith(direct[0]))
        if (hit) return hit
      }
      const upper = txt.toUpperCase()
      let best = null
      for (const i of list) {
        const code = intentCode(i.summary)
        if (!code) continue
        const found = new RegExp('(^|[^A-Z0-9])' + code + '([^0-9]|$)').test(upper)
        if (found && (!best || code.length > intentCode(best.summary).length)) best = i
      }
      if (best) return best
      const norm = txt.replace(/\s+/g, '').toUpperCase()
      for (const i of list) {
        const summ = String(i.summary || '').replace(/\s+/g, '')
        if (summ.length >= 16) {
          const head = summ.slice(0, Math.min(48, summ.length)).toUpperCase()
          if (norm.includes(head)) return i
        }
      }
      return null
    }

    function eventKindLabel(kind) {
      const map = {
        fact_recorded: '写入证据',
        intent_claimed: '领取意图',
        intent_finished: '完成意图',
        intent_dispatched: '派发意图',
        message: '消息',
      }
      return map[String(kind || '')] || String(kind || '')
    }

    function fmtElapsed(seconds) {
      const total = Math.max(0, Math.floor(Number(seconds) || 0))
      if (total < 60) return total + ' 秒'
      if (total < 3600) return Math.floor(total / 60) + ' 分 ' + (total % 60) + ' 秒'
      return Math.floor(total / 3600) + ' 小时 ' + Math.floor((total % 3600) / 60) + ' 分'
    }

    
    function severityTone(value) {
      const s = String(value || '').toLowerCase()
      if (/critical|high|严重|高危|danger/.test(s)) return 'danger'
      if (/medium|中危|warn/.test(s)) return 'warn'
      if (/low|低危|info/.test(s)) return 'info'
      return ''
    }

    const FINDING_SEVERITY_FILTERS = [
      { key: 'all', label: '全部' },
      { key: 'critical', label: '严重' },
      { key: 'high', label: '高危' },
      { key: 'medium', label: '中危' },
      { key: 'low', label: '低危' },
      { key: 'other', label: '其他' },
    ]
    const FINDING_SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, other: 4 }
    const FINDING_PREVIEW_LIMIT = 6
    const RUBRIC_IMPORT_TEMPLATE = JSON.stringify({
      id: 'my-rubric',
      name: '自定义评分手册',
      description: '在此填写评分手册的适用说明，可直接修改或删除本字段。',
      scoring_mode: 'single',
      items: [
        {
          code: 'H1',
          title: '示例条目：高危漏洞',
          criteria: '在此填写命中该条目的判定条件、前置条件与所需证据。',
          score_min: 50,
          score_max: 100,
          severity: 'high',
          notes: '可选：补充计分说明或排除条件。',
        },
      ],
    }, null, 2)

    function findingSeverityKey(finding) {
      const f = finding || {}
      const raw = String(f.severity || f.severity_cn || '').trim().toLowerCase()
      if (/critical|严重/.test(raw)) return 'critical'
      if (/high|高危/.test(raw)) return 'high'
      if (/medium|中危/.test(raw)) return 'medium'
      if (/low|低危/.test(raw)) return 'low'
      return 'other'
    }

    function findingSeverityLabel(key) {
      const found = FINDING_SEVERITY_FILTERS.find(item => item.key === key)
      return found ? found.label : '其他'
    }

    function severityLabel(value) {
      const s = String(value || '').toLowerCase()
      if (/critical|high|严重|高危|danger/.test(s)) return '高危'
      if (/medium|中危|warn/.test(s)) return '警告'
      if (/low|低危|info/.test(s)) return '提示'
      return value || '提示'
    }

    function gapReasonLabel(reason) {
      const raw = String(reason || '').trim()
      const map = {
        params_untested: '参数级判据未覆盖',
        untested_endpoint: '未测端点',
        untested_host: '未测主机',
        untested_class: '未测漏洞类',
        coverage_gap: '覆盖缺口',
      }
      return map[raw] || raw || '覆盖缺口'
    }

    function shortGapRef(ref) {
      const s = String(ref || '').trim()
      if (!s) return ''
      if (/^https?:\/\//i.test(s)) return s
      const parts = s.split(',').map(x => x.trim()).filter(Boolean)
      if (parts.length > 3) return '涉及 ' + parts.length + ' 个参数/端点标识（明细见 Armament 仪表盘）'
      return s.length > 160 ? s.slice(0, 160) + '…' : s
    }

    function intentTone(status, statusCn) {
      const s = String(status || '') + ' ' + String(statusCn || '')
      if (/running|claimed|leased|执行|运行/.test(s)) return 'ok'
      if (/quarantined|隔离/.test(s)) return 'warn'
      if (/paused|blocked|暂停|阻塞/.test(s)) return 'warn'
      if (/failed|error|失败/.test(s)) return 'danger'
      if (/done|completed|已完成|完成/.test(s)) return 'info'
      return ''
    }

    function Tag(props) {
      return h('span', { className: 'ds-ha-tag ' + (props.tone || '') }, props.children)
    }

    function ArmamentView(props) {
      const sessionId = props && props.sessionId ? String(props.sessionId) : ''
      const [health, setHealth] = useState(null)
      const [targets, setTargets] = useState([])
      const [target, setTarget] = useState('')
      const [snap, setSnap] = useState(null)
      const [error, setError] = useState('')
      const [loading, setLoading] = useState(true)
      const [refreshNonce, setRefreshNonce] = useState(0)
      const [bootNonce, setBootNonce] = useState(0)
      const [booted, setBooted] = useState(false)
      const [fetchedAt, setFetchedAt] = useState('')
      const [selectedFindingId, setSelectedFindingId] = useState('')
      const [selectedEventKey, setSelectedEventKey] = useState('')
      const [findingSeverity, setFindingSeverity] = useState('all')
      const [findingExpanded, setFindingExpanded] = useState(false)
      const [panelTab, setPanelTab] = useState('overview')
      const [proxyDialog, setProxyDialog] = useState(null)
      const [proxyBusy, setProxyBusy] = useState(false)
      const [proxyError, setProxyError] = useState('')
      const [proxyNotice, setProxyNotice] = useState('')
      const [rubrics, setRubrics] = useState(null)
      const [rubricId, setRubricId] = useState('')
      const [rubricDetail, setRubricDetail] = useState(null)
      const [rubricBusy, setRubricBusy] = useState(false)
      const [rubricError, setRubricError] = useState('')
      const [rubricNotice, setRubricNotice] = useState('')
      const [rubricEditor, setRubricEditor] = useState(null)
      const [gradeBusyId, setGradeBusyId] = useState('')
      const [gradeError, setGradeError] = useState('')
      const [continueNote, setContinueNote] = useState('')
      const [continueBusy, setContinueBusy] = useState(false)
      const [continueError, setContinueError] = useState('')
      const [updateInfo, setUpdateInfo] = useState(null)
      const [updateNotice, setUpdateNotice] = useState('')
      const [updateDialogOpen, setUpdateDialogOpen] = useState(false)
      const [updateAction, setUpdateAction] = useState('')
      const [targetMenuOpen, setTargetMenuOpen] = useState(false)
      const [deleteQueue, setDeleteQueue] = useState([])
      const [deleteBusy, setDeleteBusy] = useState(false)
      const [deleteError, setDeleteError] = useState('')
      const [bulkTargetMode, setBulkTargetMode] = useState(false)
      const [bulkSelected, setBulkSelected] = useState([])
      const [targetNotice, setTargetNotice] = useState('')
      const [campaignDialog, setCampaignDialog] = useState(null)
      const [campaignBusy, setCampaignBusy] = useState(false)
      const [campaignError, setCampaignError] = useState('')
      const [campaignNotice, setCampaignNotice] = useState('')
      const targetRef = useRef('')
      const rubricIdRef = useRef('')
      const targetPickerRef = useRef(null)
      const pendingContinueId = snap && Array.isArray(snap.pending_continue) && snap.pending_continue[0] ? snap.pending_continue[0].id : ''
      useEffect(() => {
        setContinueNote('')
        setContinueError('')
      }, [pendingContinueId])
      targetRef.current = target

      useEffect(() => {
        let stopped = false
        setBooted(false)
        setTargetMenuOpen(false)
        setFindingSeverity('all')
        setFindingExpanded(false)
        const boot = async () => {
          try {
            const [healthData, list, sessionData] = await Promise.all([
              getJson('/api/armament/health'),
              getJson('/api/armament/targets?fresh=1'),
              sessionId ? getJson('/api/armament/session?session=' + encodeURIComponent(sessionId)) : Promise.resolve(null),
            ])
            if (stopped) return
            setHealth(healthData)
            const safeList = Array.isArray(list.targets) ? list.targets : []
            setTargets(safeList)
            if (sessionId) {
              // 一对话一项目：只采用本对话自己的绑定；绝不回落到 current / 上次目标 / 列表第一个。
              const bound = sessionData && sessionData.target ? safeList.find(t => t.name === sessionData.target) : null
              if (bound) {
                setTarget(bound.name)
                setLoading(true)
              } else {
                setTarget('')
                setSnap(null)
                setLoading(false)
              }
            } else {
              const saved = safeList.find(t => t.name === targetRef.current)
              const current = saved || safeList.find(t => t.current) || safeList[0]
              if (current) {
                setTarget(current.name)
                setLoading(true)
              } else {
                setTarget('')
                setSnap(null)
                setLoading(false)
              }
            }
          } catch (err) {
            if (stopped) return
            setError(err.message || String(err))
            setLoading(false)
          } finally {
            if (!stopped) setBooted(true)
          }
        }
        void boot()
        return () => { stopped = true }
      }, [sessionId, bootNonce])

      useEffect(() => {
        let stopped = false
        const load = async () => {
          try {
            const data = await getJson('/api/armament/update')
            if (stopped) return
            setUpdateInfo(data)
            if (data && data.stale && !data.checking && !data.updating) {
              try {
                const started = await postJson('/api/armament/update', { action: 'check', force: false })
                if (!stopped) setUpdateInfo(started)
              } catch (err) {
                if (!stopped) setUpdateNotice(err.message || String(err))
              }
            }
          } catch (err) {
            if (!stopped) setUpdateNotice(err.message || String(err))
          }
        }
        void load()
        return () => { stopped = true }
      }, [])

      const updatePolling = Boolean(updateInfo && (updateInfo.checking || updateInfo.updating))

      useEffect(() => {
        if (!updatePolling) return undefined
        let stopped = false
        const timer = window.setInterval(async () => {
          try {
            const data = await getJson('/api/armament/update')
            if (!stopped) {
              setUpdateInfo(data)
              if (data && (data.checking || data.updating || data.restart_required)) setUpdateNotice('')
            }
          } catch {}
        }, 1000)
        return () => {
          stopped = true
          window.clearInterval(timer)
        }
      }, [updatePolling])

      // 未绑定项目时轻量轮询：Router 在后台用 armament_project_create 创建并绑定后自动切入该项目。
      useEffect(() => {
        if (!sessionId || target || !booted || error) return undefined
        let stopped = false
        let timer
        const tick = async () => {
          try {
            const [sessionData, list] = await Promise.all([
              getJson('/api/armament/session?session=' + encodeURIComponent(sessionId)),
              getJson('/api/armament/targets?fresh=1'),
            ])
            if (stopped) return
            const safeList = Array.isArray(list.targets) ? list.targets : []
            setTargets(safeList)
            if (sessionData && sessionData.target && safeList.some(t => t.name === sessionData.target)) {
              setLoading(true)
              setSnap(null)
              setTarget(sessionData.target)
              return
            }
            setLoading(false)
            timer = window.setTimeout(tick, 2000)
          } catch (err) {
            if (stopped) return
            setLoading(false)
            timer = window.setTimeout(tick, 3500)
          }
        }
        void tick()
        return () => {
          stopped = true
          window.clearTimeout(timer)
        }
      }, [sessionId, target, error, booted])

      useEffect(() => {
        if (!target) {
          setSnap(null)
          setLoading(false)
          return undefined
        }
        let stopped = false
        let timer
        setLoading(true)
        const tick = async () => {
          try {
            const query = sessionId
              ? 'session=' + encodeURIComponent(sessionId)
              : 't=' + encodeURIComponent(target)
            const data = await getJson('/api/armament/snapshot?' + query)
            if (stopped) return
            setSnap(data.snapshot || null)
            setError('')
            setLoading(false)
            setFetchedAt(new Date().toLocaleTimeString('zh-CN', { hour12: false }))
            timer = window.setTimeout(tick, 2000)
          } catch (err) {
            if (stopped) return
            setError(err.message || String(err))
            setLoading(false)
            timer = window.setTimeout(tick, 3500)
          }
        }
        void tick()
        return () => {
          stopped = true
          window.clearTimeout(timer)
        }
      }, [target, refreshNonce, sessionId])

      useEffect(() => {
        if (!selectedFindingId && !selectedEventKey && !updateDialogOpen && !targetMenuOpen && !deleteQueue.length && !campaignDialog && !proxyDialog && !rubricEditor) return undefined
        const onKeyDown = (event) => {
          if (event.key !== 'Escape') return
          if (selectedFindingId) setSelectedFindingId('')
          if (selectedEventKey) setSelectedEventKey('')
          if (updateDialogOpen && !(updateInfo && updateInfo.updating)) setUpdateDialogOpen(false)
          if (targetMenuOpen) setTargetMenuOpen(false)
          if (deleteQueue.length && !deleteBusy) {
            setDeleteQueue([])
            setDeleteError('')
          }
          if (campaignDialog && !campaignBusy) {
            setCampaignDialog(null)
            setCampaignError('')
          }
          if (proxyDialog && !proxyBusy) setProxyDialog(null)
          if (rubricEditor && !rubricBusy) setRubricEditor(null)
        }
        window.addEventListener('keydown', onKeyDown)
        return () => window.removeEventListener('keydown', onKeyDown)
      }, [selectedFindingId, selectedEventKey, updateDialogOpen, updateInfo, targetMenuOpen, deleteQueue, deleteBusy, campaignDialog, campaignBusy, proxyDialog, proxyBusy, rubricEditor, rubricBusy])

      useEffect(() => {
        if (!targetMenuOpen) return undefined
        const onDocMouseDown = (event) => {
          if (targetPickerRef.current && !targetPickerRef.current.contains(event.target)) {
            setTargetMenuOpen(false)
          }
        }
        document.addEventListener('mousedown', onDocMouseDown)
        return () => document.removeEventListener('mousedown', onDocMouseDown)
      }, [targetMenuOpen])

      const manualRefresh = useCallback(() => {
        setError('')
        if (!target) {
          setLoading(true)
          setBootNonce(v => v + 1)
          return
        }
        setRefreshNonce(v => v + 1)
        setLoading(true)
      }, [target])

      const selectRubric = useCallback(async (id) => {
        const rid = String(id || '').trim()
        if (!rid) {
          rubricIdRef.current = ''
          setRubricId('')
          setRubricDetail(null)
          return
        }
        try {
          const detail = await getJson('/api/armament/rubrics?id=' + encodeURIComponent(rid))
          rubricIdRef.current = rid
          setRubricId(rid)
          setRubricDetail(detail && detail.rubric ? detail.rubric : null)
        } catch (err) {
          setRubricError(err.message || String(err))
        }
      }, [])

      const refreshRubrics = useCallback(async (preferId) => {
        try {
          const data = await getJson('/api/armament/rubrics')
          setRubrics(data)
          const list = Array.isArray(data.rubrics) ? data.rubrics : []
          const requested = preferId === undefined ? (rubricIdRef.current || data.default_id || '') : String(preferId || '')
          let want = requested
          if (!want || !list.some(r => r.id === want)) {
            want = data.default_id && list.some(r => r.id === data.default_id) ? data.default_id : ((list[0] && list[0].id) || '')
          }
          await selectRubric(want)
        } catch (err) {
          setRubricError(err.message || String(err))
        }
      }, [selectRubric])

      useEffect(() => {
        void refreshRubrics()
      }, [refreshRubrics])

      const rubricAction = useCallback(async (op, payload) => {
        if (rubricBusy) return
        setRubricBusy(true)
        setRubricError('')
        setRubricNotice('')
        try {
          const resp = await postJson('/api/armament/rubrics', Object.assign({ op }, payload || {}))
          if (op === 'export') {
            const rubric = resp && resp.rubric ? resp.rubric : null
            if (!rubric) throw new Error('导出失败：未返回手册内容')
            downloadJsonFile((rubric.id || 'rubric') + '.json', rubric)
            setRubricNotice('已导出评分手册：' + (rubric.name || rubric.id))
            return
          }
          if (op === 'delete') {
            setRubricNotice('已删除评分手册')
            await refreshRubrics('')
            return
          }
          if (op === 'set_default') {
            setRubricNotice('已设为默认评分手册')
            await refreshRubrics(rubricIdRef.current)
            return
          }
          const rid = resp && resp.rubric && resp.rubric.id ? resp.rubric.id : undefined
          setRubricNotice(op === 'duplicate' ? '已复制评分手册' : '已更新评分手册')
          await refreshRubrics(rid)
        } catch (err) {
          setRubricError(err.message || String(err))
        } finally {
          setRubricBusy(false)
        }
      }, [rubricBusy, refreshRubrics])

      const openCreateRubric = useCallback(() => {
        setRubricError('')
        setRubricNotice('')
        setRubricEditor({ mode: 'create', name: '', description: '', scoring_mode: 'single', items: [emptyRubricItem()] })
      }, [])

      const openEditRubric = useCallback(() => {
        setRubricError('')
        setRubricNotice('')
        const targetRubric = rubricDetail && rubricDetail.id === rubricIdRef.current ? rubricDetail : null
        if (!targetRubric) {
          setRubricError('请先选择一本评分手册再编辑')
          return
        }
        setRubricEditor({
          mode: 'edit',
          id: targetRubric.id,
          name: targetRubric.name || '',
          description: targetRubric.description || '',
          scoring_mode: targetRubric.scoring_mode === 'multi' ? 'multi' : 'single',
          items: (Array.isArray(targetRubric.items) ? targetRubric.items : []).map(it => Object.assign(emptyRubricItem(), it)),
        })
      }, [rubricDetail])

      const openImportRubric = useCallback(() => {
        setRubricError('')
        setRubricNotice('')
        setRubricEditor({ mode: 'import', importText: RUBRIC_IMPORT_TEMPLATE, overwrite: false })
      }, [])

      const patchRubricEditor = useCallback((field, value) => {
        setRubricEditor(prev => (prev ? Object.assign({}, prev, { [field]: value }) : prev))
      }, [])

      const patchRubricItem = useCallback((index, field, value) => {
        setRubricEditor(prev => {
          if (!prev) return prev
          const items = Array.isArray(prev.items) ? prev.items.slice() : []
          items[index] = Object.assign({}, items[index] || emptyRubricItem(), { [field]: value })
          return Object.assign({}, prev, { items })
        })
      }, [])

      const addRubricItem = useCallback(() => {
        setRubricEditor(prev => (prev ? Object.assign({}, prev, { items: (Array.isArray(prev.items) ? prev.items : []).concat([emptyRubricItem()]) }) : prev))
      }, [])

      const removeRubricItem = useCallback((index) => {
        setRubricEditor(prev => {
          if (!prev) return prev
          const items = Array.isArray(prev.items) ? prev.items.slice() : []
          items.splice(index, 1)
          return Object.assign({}, prev, { items })
        })
      }, [])

      const submitRubricEditor = useCallback(async () => {
        if (!rubricEditor || rubricBusy) return
        setRubricBusy(true)
        setRubricError('')
        setRubricNotice('')
        try {
          let resp
          let successText = '已保存评分手册'
          if (rubricEditor.mode === 'import') {
            const raw = String(rubricEditor.importText || '').trim()
            if (!raw) throw new Error('请粘贴评分手册 JSON，或选择 JSON 文件')
            let parsed
            try {
              parsed = JSON.parse(raw)
            } catch (err) {
              throw new Error('JSON 解析失败：' + (err.message || String(err)))
            }
            resp = await postJson('/api/armament/rubrics', {
              op: 'import',
              rubric: parsed,
              overwrite: rubricEditor.overwrite === true,
            })
            successText = '已导入评分手册（仅保存在本机数据目录）'
          } else {
            const items = (Array.isArray(rubricEditor.items) ? rubricEditor.items : []).map(it => ({
              code: String(it.code || '').trim(),
              title: String(it.title || '').trim(),
              criteria: String(it.criteria || '').trim(),
              score_min: Number(it.score_min),
              score_max: Number(it.score_max),
              severity: it.severity || 'medium',
              notes: String(it.notes || '').trim(),
            }))
            const payload = {
              name: String(rubricEditor.name || '').trim(),
              description: String(rubricEditor.description || '').trim(),
              scoring_mode: rubricEditor.scoring_mode === 'multi' ? 'multi' : 'single',
              items,
            }
            resp = rubricEditor.mode === 'edit'
              ? await postJson('/api/armament/rubrics', { op: 'update', id: rubricEditor.id, patch: payload })
              : await postJson('/api/armament/rubrics', { op: 'create', rubric: payload })
          }
          const rid = resp && resp.rubric && resp.rubric.id ? resp.rubric.id : undefined
          setRubricEditor(null)
          setRubricNotice(successText)
          await refreshRubrics(rid)
        } catch (err) {
          setRubricError(err.message || String(err))
        } finally {
          setRubricBusy(false)
        }
      }, [rubricEditor, rubricBusy, refreshRubrics])

      const gradeFinding = useCallback(async (findingId) => {
        if (!findingId || gradeBusyId) return
        setGradeBusyId(findingId)
        setGradeError('')
        try {
          await postJson('/api/armament/grade', {
            target: targetRef.current,
            finding_id: findingId,
            sessionId,
          })
          setRefreshNonce(v => v + 1)
        } catch (err) {
          setGradeError(err.message || String(err))
        } finally {
          setGradeBusyId('')
        }
      }, [gradeBusyId, sessionId])

      const openUpdateDialog = useCallback(() => {
        setUpdateNotice('')
        setUpdateDialogOpen(true)
      }, [])

      const checkUpdate = useCallback(async () => {
        setUpdateNotice('')
        setUpdateAction('check')
        setUpdateDialogOpen(true)
        setUpdateInfo(prev => ({
          ...(prev || { current_version: (health && health.version) || '', latest_version: '' }),
          checking: true,
          updating: false,
          update_available: false,
          restart_required: false,
          phase: 'checking',
          progress: 5,
          message: '正在检查最新版本…',
          error: '',
          release_title: '',
          release_date: '',
          release_notes: [],
        }))
        try {
          const data = await postJson('/api/armament/update', { action: 'check', force: true })
          setUpdateInfo(data)
        } catch (err) {
          const message = err.message || String(err)
          setUpdateNotice(message)
          setUpdateInfo(prev => prev ? { ...prev, checking: false, updating: false, phase: 'error', error: message } : prev)
        }
      }, [health])

      const applyUpdate = useCallback(async () => {
        setUpdateNotice('')
        setUpdateAction('apply')
        setUpdateDialogOpen(true)
        setUpdateInfo(prev => ({
          ...(prev || {}),
          checking: false,
          updating: true,
          restart_required: false,
          phase: 'updating',
          progress: 5,
          message: '正在从 GitHub 拉取新版本…',
          error: '',
        }))
        try {
          const data = await postJson('/api/armament/update', { action: 'apply' })
          setUpdateInfo(data)
        } catch (err) {
          const message = err.message || String(err)
          setUpdateNotice(message)
          setUpdateInfo(prev => prev ? { ...prev, checking: false, updating: false, phase: 'error', error: message } : prev)
        }
      }, [])

      const selectTarget = useCallback(async (next) => {
        const name = String(next || '').trim()
        if (!name) return
        setTargetMenuOpen(false)
        if (name === targetRef.current) return
        if (sessionId) {
          try {
            await postJson('/api/armament/session', { session: sessionId, target: name })
          } catch (err) {
            setError(err.message || String(err))
            return
          }
        }
        setTarget(name)
        setLoading(true)
        setSnap(null)
        setError('')
        setSelectedFindingId('')
        setSelectedEventKey('')
        setFindingSeverity('all')
        setFindingExpanded(false)
        setCampaignDialog(null)
        setCampaignError('')
        setCampaignNotice('')
      }, [sessionId])

      const openDeleteTargetDialog = useCallback((name) => {
        const value = String(name || '').trim()
        if (!value) return
        setTargetMenuOpen(false)
        setDeleteError('')
        setDeleteQueue([value])
      }, [])

      const closeDeleteTargetDialog = useCallback(() => {
        if (deleteBusy) return
        setDeleteQueue([])
        setDeleteError('')
      }, [deleteBusy])

      const toggleBulkTarget = useCallback((name) => {
        setBulkSelected(prev => (prev.includes(name) ? prev.filter(x => x !== name) : [...prev, name]))
      }, [])

      const toggleBulkAllTargets = useCallback(() => {
        setBulkSelected(prev => {
          const allSelected = targets.length > 0 && targets.every(t => prev.includes(t.name))
          return allSelected ? [] : targets.map(t => t.name)
        })
      }, [targets])

      const openBulkDeleteDialog = useCallback(() => {
        if (!bulkSelected.length) return
        setTargetMenuOpen(false)
        setDeleteError('')
        setDeleteQueue(bulkSelected.slice())
      }, [bulkSelected])

      const confirmDeleteTargets = useCallback(async () => {
        const queue = deleteQueue.slice()
        if (!queue.length || deleteBusy) return
        setDeleteBusy(true)
        setDeleteError('')
        setTargetNotice('')
        try {
          const resp = await postJson('/api/armament/targets/delete', { targets: queue })
          const results = Array.isArray(resp && resp.results) ? resp.results : []
          const succeeded = results.filter(r => r && r.ok)
          const failed = results.filter(r => r && !r.ok)
          const deletedNames = new Set()
          for (const r of succeeded) {
            if (r.target) deletedNames.add(r.target)
            if (r.name) deletedNames.add(r.name)
          }
          let nextList = []
          try {
            const list = await getJson('/api/armament/targets?fresh=1')
            nextList = Array.isArray(list.targets) ? list.targets : []
          } catch {
            nextList = targets.filter(t => !deletedNames.has(t.name))
          }
          setTargets(nextList)
          setBulkSelected(prev => prev.filter(name => !deletedNames.has(name)))
          if (!nextList.some(t => t.name === target)) setBulkTargetMode(false)
          const currentRemoved = deletedNames.has(targetRef.current)
          if (currentRemoved) {
            setTarget('')
            setSnap(null)
            setFetchedAt('')
            setSelectedFindingId('')
            setSelectedEventKey('')
            setFindingSeverity('all')
            setFindingExpanded(false)
            if (!sessionId) {
              const fallback = nextList.find(t => t.current) || nextList[0]
              if (fallback) {
                setTarget(fallback.name)
                setLoading(true)
              } else {
                setLoading(false)
              }
            } else {
              setLoading(false)
            }
          }
          setDeleteQueue([])
          setError('')
          if (failed.length) {
            const detail = failed.slice(0, 6).map(f => `${f.target || '未知项目'}（${f.error || f.code || '删除失败'}）`).join('；')
            setTargetNotice(`已删除 ${succeeded.length} 个项目，${failed.length} 个失败：${detail}${failed.length > 6 ? ' 等' : ''}`)
          } else {
            setTargetNotice(`已删除 ${succeeded.length} 个项目（已移入回收站）`)
          }
        } catch (err) {
          setDeleteError(err.message || String(err))
        } finally {
          setDeleteBusy(false)
        }
      }, [deleteQueue, deleteBusy, targets, sessionId, target])

      useEffect(() => {
        if (!targetNotice) return undefined
        const timer = window.setTimeout(() => setTargetNotice(''), 10000)
        return () => window.clearTimeout(timer)
      }, [targetNotice])

      useEffect(() => {
        if (!campaignNotice) return undefined
        const timer = window.setTimeout(() => setCampaignNotice(''), 6000)
        return () => window.clearTimeout(timer)
      }, [campaignNotice])

      const openCampaignDialog = useCallback((action, params, title, message, danger) => {
        if (!targetRef.current) return
        setCampaignNotice('')
        setCampaignError('')
        setCampaignDialog({ action, params: params || {}, title: title || '确认操作', message: message || '', danger: Boolean(danger) })
      }, [])

      const closeCampaignDialog = useCallback(() => {
        if (campaignBusy) return
        setCampaignDialog(null)
        setCampaignError('')
      }, [campaignBusy])

      const confirmCampaignAction = useCallback(async () => {
        if (!campaignDialog || campaignBusy) return
        const name = String(targetRef.current || '').trim()
        if (!name) {
          setCampaignError('当前没有选中项目')
          return
        }
        setCampaignBusy(true)
        setCampaignError('')
        try {
          const resp = await postJson('/api/armament/campaign', {
            target: name,
            action: campaignDialog.action,
            params: campaignDialog.params || {},
            reason: campaignDialog.reason || '',
          })
          setCampaignDialog(null)
          const summary = resp && typeof resp.summary === 'string' ? resp.summary : ''
          setCampaignNotice((summary ? summary + '：' : '') + '操作已执行')
          setRefreshNonce(v => v + 1)
        } catch (err) {
          setCampaignError(err.message || String(err))
        } finally {
          setCampaignBusy(false)
        }
      }, [campaignDialog, campaignBusy])

      const proxyAction = useCallback(async (op, payload) => {
        if (proxyBusy) return
        setProxyBusy(true)
        setProxyError('')
        setProxyNotice('')
        try {
          const resp = await postJson('/api/armament/proxy-pool', Object.assign({ op }, payload || {}))
          if (op === 'test') {
            const p = resp && resp.proxy ? resp.proxy : {}
            const testOk = p.last_check_ok === true
            setProxyNotice(testOk ? '代理可用（TCP 连接成功）' : ('代理测试失败：' + (p.last_check_error || 'TCP 连接失败或超时')))
          } else {
            setProxyNotice('已更新代理池（全局共享）')
          }
          setRefreshNonce(v => v + 1)
        } catch (err) {
          setProxyError(err.message || String(err))
        } finally {
          setProxyBusy(false)
        }
      }, [proxyBusy])

      const openAddProxyDialog = useCallback(() => {
        setProxyError('')
        setProxyNotice('')
        setProxyDialog({ mode: 'add', name: '', url: '', note: '', enabled: true })
      }, [])

      const openEditProxyDialog = useCallback((proxy) => {
        setProxyError('')
        setProxyNotice('')
        setProxyDialog({
          mode: 'edit',
          id: proxy.id || '',
          name: proxy.name || '',
          url: proxy.url || proxy.display_url || '',
          note: proxy.note || '',
          enabled: proxy.enabled !== false,
        })
      }, [])

      const submitProxyDialog = useCallback(async () => {
        if (!proxyDialog || proxyBusy) return
        const payload = {
          name: String(proxyDialog.name || '').trim(),
          note: String(proxyDialog.note || '').trim(),
        }
        if (proxyDialog.mode === 'add') {
          payload.url = String(proxyDialog.url || '').trim()
          if (!payload.url) {
            setProxyError('请填写代理地址，例如 http://127.0.0.1:7890 或 socks5://user:pass@host:1080')
            return
          }
        } else {
          payload.id = proxyDialog.id
          payload.patch = { name: payload.name, note: payload.note, enabled: proxyDialog.enabled !== false }
        }
        setProxyBusy(true)
        setProxyError('')
        try {
          await postJson('/api/armament/proxy-pool', Object.assign({ op: proxyDialog.mode === 'add' ? 'add' : 'update' }, payload))
          setProxyDialog(null)
          setProxyNotice('已保存代理配置（全局共享）')
          setRefreshNonce(v => v + 1)
        } catch (err) {
          setProxyError(err.message || String(err))
        } finally {
          setProxyBusy(false)
        }
      }, [proxyDialog, proxyBusy])

      const submitContinue = useCallback(async (decision) => {
        const pending = snap && Array.isArray(snap.pending_continue) ? snap.pending_continue : []
        const current = pending[0]
        if (!current || continueBusy) return
        setContinueBusy(true)
        setContinueError('')
        try {
          await postJson('/api/armament/continue', {
            id: current.id,
            decision,
            note: String(continueNote || '').trim(),
          })
          setContinueNote('')
          setRefreshNonce(v => v + 1)
        } catch (err) {
          setContinueError(err.message || String(err))
        } finally {
          setContinueBusy(false)
        }
      }, [snap, continueBusy, continueNote])

      const dshWorkers = snap && Array.isArray(snap.dsh_workers) ? snap.dsh_workers : []
      const dshActive = dshWorkers.filter(w => w.status === 'running')
      const intentStatus = snap ? Object.entries(snap.intent_counts.by_status || {}) : []
      const findings = snap && Array.isArray(snap.findings) ? snap.findings.slice() : []
      const severityCounts = { all: findings.length, critical: 0, high: 0, medium: 0, low: 0, other: 0 }
      for (const f of findings) {
        const key = findingSeverityKey(f)
        severityCounts[key] = (severityCounts[key] || 0) + 1
      }
      const severityFilters = FINDING_SEVERITY_FILTERS.filter(item => item.key !== 'other' || severityCounts.other > 0)
      const activeFindingSeverity = severityFilters.some(item => item.key === findingSeverity) ? findingSeverity : 'all'
      const activeFindingSeverityLabel = findingSeverityLabel(activeFindingSeverity)
      const filteredFindings = findings
        .filter(f => activeFindingSeverity === 'all' || findingSeverityKey(f) === activeFindingSeverity)
        .sort((a, b) => (FINDING_SEVERITY_RANK[findingSeverityKey(a)] - FINDING_SEVERITY_RANK[findingSeverityKey(b)]) || (Number(b.reportable) - Number(a.reportable)))
      const visibleFindings = findingExpanded ? filteredFindings : filteredFindings.slice(0, FINDING_PREVIEW_LIMIT)
      const hiddenFindingCount = Math.max(0, filteredFindings.length - visibleFindings.length)
      const findingEmptyText = activeFindingSeverity === 'all' ? '暂无发现记录' : ('暂无' + activeFindingSeverityLabel + '级别漏洞')
      const selectedFinding = selectedFindingId && snap && Array.isArray(snap.findings)
        ? snap.findings.find(f => f.id === selectedFindingId) || null
        : null
      const intents = snap && Array.isArray(snap.intents) ? snap.intents : []
      const sortedIntents = intents.slice().sort((a, b) => {
        const rank = (x) => /running|claimed|leased|执行|运行/.test((x.status || '') + (x.status_cn || '')) ? 0 : (/quarantined|隔离|paused|blocked|暂停|阻塞/.test((x.status || '') + (x.status_cn || '')) ? 1 : 2)
        return rank(a) - rank(b) || (b.priority || 0) - (a.priority || 0)
      })
      const targetMeta = targets.find(t => t.name === target) || null
      const timelineAll = snap && Array.isArray(snap.timeline) ? snap.timeline : []
      const todayKey = localDateKey(new Date())
      const isTodayIso = (value) => Boolean(value) && String(value).slice(0, 10) === todayKey
      const dshToday = timelineAll.filter(e => /^dsh:/i.test(String(e.actor || '')) && (!e.ts_iso || isTodayIso(e.ts_iso)))
      const dshTodayNewest = dshToday.slice().reverse()
      const dshTodayRowsAll = dshTodayNewest.filter(e => e.kind !== 'queue_low')
      const dshTodayRows = dshTodayRowsAll.slice(0, 4)
      const dshEvidenceToday = dshToday.filter(e => e.kind === 'fact_recorded').length
      const dshDoneToday = intents.filter(i => /^dsh:/i.test(String(i.owner || '')) && isTodayIso(i.completed_at || i.updated_at))
      const selectedEvent = selectedEventKey ? dshTodayRowsAll.find(e => eventKey(e) === selectedEventKey) || null : null
      const selectedEventIntent = selectedEvent ? findIntentForEvent(selectedEvent, intents) : null

      const renderDshWorker = (w, idx) => {
        const metaParts = ['执行中 · 已运行 ' + fmtElapsed(w.elapsed_seconds)]
        if (w.intent_id) metaParts.push('意图 ' + w.intent_id)
        else metaParts.push('手动派单 · 未领取意图')
        if (w.target) metaParts.push('目标 ' + w.target)
        const title = (w.name || 'DSH Worker') + (w.label ? ' · ' + w.label : '')
        return h('div', { className: 'ds-ha-dsh-worker', key: w.id || idx, title },
          h('span', { className: 'ds-ha-dsh-spinner' }),
          h('div', { className: 'ds-ha-dsh-worker-main' },
            h('div', { className: 'ds-ha-dsh-worker-title' }, title),
            h('div', { className: 'ds-ha-dsh-worker-sub' }, metaParts.join(' · ')),
          ),
        )
      }

      const renderRubricsPanel = () => {
        const data = rubrics || { default_id: '', rubrics: [], count: 0 }
        const list = Array.isArray(data.rubrics) ? data.rubrics : []
        const defaultRubric = list.find(r => r.id === data.default_id) || null
        const selected = rubricDetail && rubricDetail.id === rubricId ? rubricDetail : null
        const items = selected && Array.isArray(selected.items) ? selected.items : []
        const sevLabel = { critical: '严重', high: '高危', medium: '中危', low: '低危', none: '暂不收录' }
        return h('section', { className: 'ds-ha-panel ds-ha-rubric-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('div', { className: 'ds-ha-panel-heading' },
              h('h3', { className: 'ds-ha-panel-title' }, '评分手册'),
              h('span', { className: 'ds-ha-panel-meta' },
                (defaultRubric ? '默认：' + (defaultRubric.name || defaultRubric.id) : '尚未设置默认手册')
                + ' · 共 ' + list.length + ' 本 · 仅存本机数据目录'),
            ),
            h('div', { style: { display: 'flex', gap: '6px', flexWrap: 'wrap' } },
              h('button', { type: 'button', className: 'ds-ha-btn', disabled: rubricBusy, onClick: openCreateRubric }, '+ 新建手册'),
              h('button', { type: 'button', className: 'ds-ha-btn', disabled: rubricBusy, onClick: openImportRubric }, '导入 JSON'),
              h('button', { type: 'button', className: 'ds-ha-btn', disabled: rubricBusy || !selected, onClick: () => rubricAction('export', { id: selected.id }) }, '导出当前'),
              h('button', { type: 'button', className: 'ds-ha-btn', disabled: rubricBusy || !selected, onClick: openEditRubric }, '编辑当前'),
              h('button', {
                type: 'button',
                className: 'ds-ha-btn' + (selected && data.default_id === selected.id ? ' is-primary' : ''),
                disabled: rubricBusy || !selected || data.default_id === selected.id,
                onClick: () => rubricAction('set_default', { id: selected.id }),
              }, '设为默认'),
            ),
          ),
          rubricNotice ? h('div', { className: 'ds-ha-campaign-hint' }, rubricNotice) : null,
          rubricError ? h('div', { className: 'ds-ha-campaign-warning danger' }, rubricError) : null,
          !list.length
            ? h('div', { className: 'ds-ha-empty' }, '尚未配置评分手册。点击“导入 JSON”导入手册（例如 EDUSRC 手册），或“新建手册”自定义一套评级条目；手册仅保存在本机 Armament 数据目录，不会进入 git 仓库或 npm 包。')
            : h('div', { className: 'ds-ha-list' }, list.map(r => {
              const isDefault = data.default_id === r.id
              const isSelected = rubricId === r.id
              return h('div', { className: 'ds-ha-row', key: r.id },
                h('div', { className: 'ds-ha-row-top' },
                  h('div', { className: 'ds-ha-row-title' },
                    h('button', {
                      type: 'button',
                      onClick: () => selectRubric(r.id),
                      style: { border: 0, background: 'transparent', color: 'inherit', font: 'inherit', padding: 0, cursor: 'pointer', textAlign: 'left' },
                      title: '查看该手册条目',
                    }, r.name || r.id),
                    ' ',
                    isDefault ? h(Tag, { tone: 'info' }, '默认') : null,
                    isSelected ? h(Tag, { tone: 'ok' }, '查看中') : null,
                  ),
                  h('div', { style: { display: 'flex', gap: '4px', flexWrap: 'wrap' } },
                    h('button', { type: 'button', className: 'ds-ha-btn', disabled: rubricBusy, onClick: () => selectRubric(r.id) }, '查看'),
                    h('button', {
                      type: 'button', className: 'ds-ha-btn', disabled: rubricBusy,
                      onClick: () => {
                        if (typeof window !== 'undefined' && !window.confirm('复制评分手册「' + (r.name || r.id) + '」？')) return
                        void rubricAction('duplicate', { id: r.id })
                      },
                    }, '复制'),
                    h('button', {
                      type: 'button', className: 'ds-ha-btn is-danger', disabled: rubricBusy,
                      onClick: () => {
                        if (typeof window !== 'undefined' && !window.confirm('删除评分手册「' + (r.name || r.id) + '」？该操作不可恢复。')) return
                        void rubricAction('delete', { id: r.id })
                      },
                    }, '删除'),
                  ),
                ),
                h('div', { className: 'ds-ha-row-sub' },
                  r.id + ' · ' + (r.scoring_mode === 'multi' ? '多选累加' : '单选最高适用')
                  + ' · ' + (r.item_count || 0) + ' 条'
                  + (r.description ? ' · ' + String(r.description).slice(0, 120) : ''),
                ),
              )
            })),
          selected
            ? h('div', { style: { marginTop: '12px' } },
              h('div', { className: 'ds-ha-modal-section-label' },
                '当前手册条目：' + (selected.name || selected.id) + '（' + (selected.scoring_mode === 'multi' ? '多选累加' : '单选最高适用，禁止累加') + '）'),
              items.length
                ? h('div', { className: 'ds-ha-rubric-items ds-ha-list' }, items.map(it => h('div', { className: 'ds-ha-row', key: it.code },
                  h('div', { className: 'ds-ha-row-top' },
                    h('div', { className: 'ds-ha-row-title' }, it.code + ' · ' + it.title),
                    h('span', { className: 'ds-ha-row-sub dim' }, (sevLabel[it.severity] || it.severity) + ' · ' + it.score_min + (it.score_min === it.score_max ? '' : '–' + it.score_max) + ' 分'),
                  ),
                  it.criteria ? h('div', { className: 'ds-ha-row-sub' }, String(it.criteria).slice(0, 260)) : null,
                )))
                : h('div', { className: 'ds-ha-empty' }, '该手册暂无条目'),
            )
            : null,
        )
      }

      const renderSnapshot = () => {
        if (!snap) return null
        const debug = snap.debug || {}
        const proxyPool = snap.proxy_pool || { default_id: 'direct', proxies: [], count: 0 }
        const proxyList = Array.isArray(proxyPool.proxies) ? proxyPool.proxies : []
        const defaultProxy = proxyPool.default_id === 'direct' ? null : proxyList.find(p => p.id === proxyPool.default_id)
        const defaultEgressLabel = proxyPool.default_id === 'direct'
          ? '直连'
          : (defaultProxy ? (defaultProxy.name || defaultProxy.display_url || defaultProxy.id) : '未设置（回退直连）')
        const pendingContinue = Array.isArray(snap.pending_continue) ? snap.pending_continue : []
        const project = snap.project || {}
        const banner = snap.banner || {}
        const blockers = Array.isArray(snap.blockers) ? snap.blockers : []
        const timebox = project.timebox || {}
        const campaignStatus = String(project.campaign_status || '')
        const campaignStatusCn = String(project.campaign_status_cn || campaignStatus || '未知')
        const campaignPresent = project.campaign_present === true
        const canControl = Boolean(health && health.allow_control)
        const tbEnabled = timebox.enabled === true
        const pausedTime = campaignStatus === 'PAUSED_TIME' || project.guard_code === 'CAMPAIGN_PAUSED_TIME'
        const pausedOther = /^PAUSED_/.test(campaignStatus) && !pausedTime
        const ended = campaignStatus === 'DONE'
        const stopped = campaignStatus === 'STOPPED'
        const activeCampaign = campaignStatus === 'RUNNING' || /^WAITING_/.test(campaignStatus) || campaignStatus === 'BLOCKED'
        const fmtMinutes = (v) => (v === null || v === undefined || !Number.isFinite(Number(v)))
          ? '—' : ((Math.round(Number(v) * 10) / 10) + ' 分钟')
        const bannerTone = banner.kind === 'danger'
          ? 'danger'
          : (/^warn/i.test(String(banner.kind || '')) ? 'warn' : ((banner.kind === 'ok' || banner.kind === 'success') ? 'ok' : ''))
        const campaignActions = []
        if (canControl) {
          if (!campaignPresent || !campaignStatus) {
            campaignActions.push({ key: 'start', label: '启用 120 分钟时间盒', primary: true, onClick: () => openCampaignDialog('campaign_start', { max_minutes: 120 }, '确认启用时间盒？', '将为项目「' + (project.name || target) + '」启用 120 分钟硬时间盒；到点后全部目标请求会被拦截，可由面板续期恢复。') })
          } else if (ended) {
            campaignActions.push({ key: 'start-force', label: '重新启用 120 分钟时间盒', primary: true, onClick: () => openCampaignDialog('campaign_start', { max_minutes: 120, force: true }, '确认重新启用时间盒？', 'campaign 已 DONE；将以 force 重开一轮 120 分钟时间盒并恢复 RUNNING。') })
          } else if (stopped) {
            campaignActions.push({ key: 'resume-stop', label: '恢复运行', primary: true, onClick: () => openCampaignDialog('campaign_resume', {}, '确认恢复 campaign？', '将把 STOPPED 的 campaign 恢复为 RUNNING，并放行目标请求。') })
          } else if (pausedTime) {
            campaignActions.push({ key: 'resume-extend', label: '续期 60 分钟并恢复', primary: true, onClick: () => openCampaignDialog('campaign_resume', { extend_minutes: 60 }, '确认续期并恢复 campaign？', '将保留已用耗时、把时间盒上限加 60 分钟并恢复 RUNNING；剩余时间约为 60 分钟减去超时部分。') })
          } else if (pausedOther) {
            campaignActions.push({ key: 'resume', label: '恢复 campaign', primary: true, onClick: () => openCampaignDialog('campaign_resume', {}, '确认恢复 campaign？', '将清除暂停状态并恢复 RUNNING；请确认暂停原因（如通道不可达）已处理。') })
          } else if (!tbEnabled) {
            campaignActions.push({ key: 'extend-enable', label: '启用 120 分钟时间盒', primary: true, onClick: () => openCampaignDialog('campaign_extend', { minutes: 120 }, '确认启用时间盒？', '当前 campaign 未启用时间盒；将把上限设为 120 分钟（从原 started_ts 起算）。') })
          } else if (activeCampaign) {
            campaignActions.push({ key: 'extend', label: '续期 60 分钟', primary: false, onClick: () => openCampaignDialog('campaign_extend', { minutes: 60 }, '确认续期 60 分钟？', '保持 started_ts 与已用耗时不变，把时间盒上限加 60 分钟。') })
          }
          if (campaignPresent && !ended && !stopped) {
            campaignActions.push({ key: 'stop', label: '停止 campaign', danger: true, onClick: () => openCampaignDialog('campaign_stop', {}, '确认停止 campaign？', '停止后所有目标请求会被拦截，Worker 会报 blocked；需要恢复时再点“恢复运行”。', true) })
          }
        }
        const campaignMetrics = []
        if (tbEnabled) {
          campaignMetrics.push(h('span', { key: 'max' }, '上限 ', h('strong', null, fmtMinutes(timebox.max_minutes))))
          campaignMetrics.push(h('span', { key: 'elapsed' }, '已用 ', h('strong', null, fmtMinutes(timebox.elapsed_minutes))))
          campaignMetrics.push(h('span', { key: 'remaining' }, '剩余 ', h('strong', null, fmtMinutes(timebox.remaining_minutes))))
        } else {
          campaignMetrics.push(h('span', { key: 'off' }, '未启用时间盒（不会因总时长自动暂停；仍受 scope 授权边界约束）'))
        }
        const campaignNote = pausedTime
          ? (project.guard_reason || project.paused_reason || '时间盒已到期，全部目标请求被拦截。')
          : (pausedOther || stopped || ended
            ? (project.guard_reason || project.paused_reason || project.status_error || '')
            : ((tbEnabled && timebox.warning ? (timebox.warning_message || '时间盒即将到期') : '') || project.guard_reason || project.paused_reason || project.status_error || (project.guard_ok === false ? 'guard 当前拒绝发包' : '')))
        const campaignTone = (pausedTime || pausedOther)
          ? 'danger'
          : (stopped ? 'warn' : (tbEnabled && timebox.warning ? 'warn' : (ended ? '' : (tbEnabled ? 'ok' : ''))))
        const campaignPanel = (project.name || target) ? h('section', { className: 'ds-ha-panel ds-ha-campaign' },
          h('div', { className: 'ds-ha-campaign-head' },
            h('div', { className: 'ds-ha-panel-heading' },
              h('h3', { className: 'ds-ha-panel-title' }, 'Campaign 时间盒'),
              h('span', { className: 'ds-ha-panel-meta' }, campaignStatusCn + (project.updated_at ? ' · 更新 ' + project.updated_at : '')),
            ),
            h(Tag, { tone: campaignTone }, pausedTime ? '时间盒已到期' : (tbEnabled ? (timebox.warning ? '时间盒即将到期' : '时间盒已开启') : '未启用时间盒')),
          ),
          h('div', { className: 'ds-ha-campaign-metrics' }, campaignMetrics),
          campaignNote ? h('div', { className: 'ds-ha-campaign-warning' + ((pausedTime || pausedOther || project.guard_ok === false) ? ' danger' : '') }, campaignNote) : null,
          campaignNotice ? h('div', { className: 'ds-ha-campaign-hint' }, campaignNotice) : null,
          h('div', { className: 'ds-ha-campaign-actions' },
            campaignActions.map(a => h('button', {
              key: a.key,
              type: 'button',
              className: 'ds-ha-btn' + (a.primary ? ' is-primary' : '') + (a.danger ? ' is-danger' : ''),
              disabled: campaignBusy,
              onClick: a.onClick,
            }, a.label)),
            !canControl ? h('span', { className: 'ds-ha-panel-meta' }, '当前为只读视图，控制项不可用') : null,
            canControl && !campaignActions.length ? h('span', { className: 'ds-ha-panel-meta' }, '当前状态暂无可执行操作') : null,
          ),
        ) : null
        const bannerNotice = banner.title ? h('div', { className: 'ds-ha-notice ' + bannerTone },
          h('span', { className: 'ds-ha-notice-dot' }),
          h('div', { className: 'ds-ha-notice-body' },
            h('div', { className: 'ds-ha-notice-title' }, banner.title),
            banner.detail ? h('div', { className: 'ds-ha-notice-detail' }, banner.detail) : null,
          ),
          (banner.primary || banner.primary_action) ? h('span', { className: 'ds-ha-notice-hint' }, banner.primary || banner.primary_action) : null,
        ) : null
        const blockersPanel = blockers.length ? h('section', { className: 'ds-ha-panel ds-ha-blockers-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('div', { className: 'ds-ha-panel-heading' },
              h('h3', { className: 'ds-ha-panel-title' }, '待处理事项'),
              h('span', { className: 'ds-ha-panel-meta' }, blockers.length + ' 项'),
            ),
          ),
          h('div', { className: 'ds-ha-blockers' }, blockers.slice(0, 8).map((b, idx) => {
            const item = b || {}
            const danger = item.severity === 'danger' || /critical|high|危险|严重|高危/.test(String(item.severity || ''))
            const actionLabels = (Array.isArray(item.actions) ? item.actions : [])
              .map(a => (a && typeof a === 'object' ? a.label : (typeof a === 'string' ? a : '')))
              .filter(Boolean)
            return h('div', { className: 'ds-ha-blocker' + (danger ? ' danger' : ''), key: String(item.id || 'blocker') + '-' + idx },
              h('div', { className: 'ds-ha-blocker-main' },
                h('div', { className: 'ds-ha-blocker-title' }, item.title || '待处理事项'),
                item.detail ? h('div', { className: 'ds-ha-blocker-detail' }, item.detail) : null,
                actionLabels.length ? h('div', { className: 'ds-ha-blocker-detail' }, '建议动作：' + actionLabels.join(' / ')) : null,
              ),
            )
          })),
        ) : null
        const dangerBlockers = blockers.some(b => b && (b.severity === 'danger' || /critical|high|危险|严重|高危/.test(String(b.severity || ''))))
        const tabs = [
          { key: 'overview', label: '概览', badge: blockers.length ? String(blockers.length) : '', tone: dangerBlockers ? 'danger' : (blockers.length ? 'warn' : '') },
          { key: 'findings', label: '发现', badge: snap.finding_counts.confirmed ? String(snap.finding_counts.confirmed) : '', tone: '' },
          { key: 'tasks', label: '任务', badge: sortedIntents.length ? String(sortedIntents.length) : '', tone: dshActive.length ? 'ok' : '' },
          { key: 'config', label: '配置', badge: '', tone: '' },
        ]
        const activeTab = tabs.some(t => t.key === panelTab) ? panelTab : 'overview'
        const tabBar = h('div', { className: 'ds-ha-tabs', role: 'tablist', 'aria-label': 'Armament 功能标签' },
          tabs.map(t => h('button', {
            key: t.key,
            type: 'button',
            role: 'tab',
            id: 'ds-ha-tab-' + t.key,
            'aria-selected': activeTab === t.key ? 'true' : 'false',
            'aria-controls': 'ds-ha-tabpanel-' + t.key,
            className: 'ds-ha-tab' + (activeTab === t.key ? ' is-active' : ''),
            onClick: () => setPanelTab(t.key),
          },
            h('span', null, t.label),
            t.badge !== '' ? h('span', { className: 'ds-ha-tab-badge' + (t.tone ? ' is-' + t.tone : '') }, String(t.badge)) : null,
          ))
        )

        const statsPanel = h('div', { className: 'ds-ha-stats' },
          h('div', { className: 'ds-ha-stat' },
            h('div', { className: 'ds-ha-stat-label' }, '已确认发现'),
            h('div', { className: 'ds-ha-stat-row' },
              h('span', { className: 'ds-ha-stat-value' }, String(snap.finding_counts.confirmed)),
              h('span', { className: 'ds-ha-stat-sub' }, '共 ' + snap.finding_counts.total + ' 条 · 可报告 ' + snap.finding_counts.reportable + ' 条'),
            ),
          ),
          h('div', { className: 'ds-ha-stat' },
            h('div', { className: 'ds-ha-stat-label' }, '意图队列'),
            h('div', { className: 'ds-ha-stat-row' },
              h('span', { className: 'ds-ha-stat-value' }, String(snap.intent_counts.total)),
              h('span', { className: 'ds-ha-stat-sub' }, intentStatus.slice(0, 4).map(([k, v]) => k + ' ' + v).join(' · ') || '暂无意图'),
            ),
          ),
          h('div', { className: 'ds-ha-stat' },
            h('div', { className: 'ds-ha-stat-label' }, '默认出口'),
            h('div', { className: 'ds-ha-stat-row' },
              h('span', { className: 'ds-ha-stat-value' }, defaultEgressLabel),
              h('span', { className: 'ds-ha-stat-sub' }, '全局共享代理池 · 共 ' + proxyList.length + ' 个代理'),
            ),
          ),
        )

        const workerPanel = h('section', { className: 'ds-ha-panel ds-ha-worker-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('div', { className: 'ds-ha-panel-heading' },
              h('h3', { className: 'ds-ha-panel-title' }, 'Worker 状态'),
              h('span', { className: 'ds-ha-panel-meta' }, dshActive.length ? (dshActive.length + ' 个 DSH Worker 执行中') : '暂无执行中的 DSH Worker'),
            ),
          ),
          dshActive.length
            ? h('div', { className: 'ds-ha-dsh-workers' }, dshActive.map(renderDshWorker))
            : h('div', { className: 'ds-ha-empty' }, '当前没有运行中的 DSH Worker 子代理'),
        )

        const dshActiveNotice = dshActive.length ? h('div', { className: 'ds-ha-notice ok' },
          h('span', { className: 'ds-ha-notice-dot' }),
          h('div', { className: 'ds-ha-notice-body' },
            h('div', { className: 'ds-ha-notice-title' }, dshActive.length + ' 个 DSH Worker 正在工作'),
            h('div', { className: 'ds-ha-notice-detail' }, dshActive.map(w => w.name || 'DSH Worker').join('、') + ' 正在执行 · 结束后自动收起'),
          ),
        ) : null

        const overviewPanel = h(React.Fragment, null,
          bannerNotice,
          campaignPanel,
          blockersPanel,
          statsPanel,
          workerPanel,
          dshActiveNotice,
        )

        const findingsSection = h('section', { className: 'ds-ha-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('h3', { className: 'ds-ha-panel-title' }, '确认发现'),
            h('span', { className: 'ds-ha-panel-meta' }, '已确认 ' + snap.finding_counts.confirmed + ' · 可报告 ' + snap.finding_counts.reportable + ' · 点击查看详情' + (snap.vuln_standard && snap.vuln_standard.name ? ' · 标准：' + snap.vuln_standard.name + (snap.vuln_standard.is_custom ? '（自定义）' : '（默认）') : '')),
          ),
          h('div', { className: 'ds-ha-sev-filter', role: 'group', 'aria-label': '按危险等级筛选确认发现' },
            severityFilters.map(item => {
              const active = activeFindingSeverity === item.key
              const count = severityCounts[item.key] || 0
              return h('button', {
                type: 'button',
                key: item.key,
                className: 'ds-ha-sev-chip sev-' + item.key + (active ? ' is-active' : '') + (count === 0 ? ' is-zero' : ''),
                'aria-pressed': active ? 'true' : 'false',
                title: item.key === 'all' ? '显示全部漏洞' : ('只看' + item.label + '级别漏洞'),
                onClick: () => {
                  setFindingSeverity(item.key)
                  setFindingExpanded(false)
                },
              },
                item.key === 'all' ? null : h('span', { className: 'ds-ha-sev-dot', 'aria-hidden': 'true' }),
                h('span', { className: 'ds-ha-sev-name' }, item.label),
                h('span', { className: 'ds-ha-sev-count' }, String(count)),
              )
            }),
          ),
          visibleFindings.length
            ? h('div', { className: 'ds-ha-list' }, visibleFindings.map(f => h('button', {
              type: 'button',
              className: 'ds-ha-finding-row',
              key: f.id,
              onClick: () => {
                setSelectedEventKey('')
                setSelectedFindingId(f.id)
              },
              title: '点击查看漏洞详情',
            },
              h('div', { className: 'ds-ha-row-top' },
                h('div', { className: 'ds-ha-row-title' }, f.title || f.id),
                h(Tag, { tone: severityTone(f.severity_cn || f.severity) }, (f.severity_cn || f.severity || '未知') + (f.reportable ? ' · 可报告' : '')),
              ),
              h('div', { className: 'ds-ha-row-sub dim' }, f.id + ' · ' + (f.state_cn || f.state || '未知') + (f.category ? ' · ' + f.category : '') + (f.cwe ? ' · ' + f.cwe : '')),
            )))
            : h('div', { className: 'ds-ha-empty ds-ha-finding-empty' }, findingEmptyText),
          hiddenFindingCount > 0
            ? h('button', { type: 'button', className: 'ds-ha-finding-more', onClick: () => setFindingExpanded(true) }, '展开其余 ' + hiddenFindingCount + ' 条')
            : (findingExpanded && filteredFindings.length > FINDING_PREVIEW_LIMIT
              ? h('button', { type: 'button', className: 'ds-ha-finding-more', onClick: () => setFindingExpanded(false) }, '收起列表')
              : null),
        )

        const findingsPanel = h('div', { className: 'ds-ha-stack' }, findingsSection)

        const todayPanel = h('section', { className: 'ds-ha-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('h3', { className: 'ds-ha-panel-title' }, '今日 DSH 测试'),
            h('span', { className: 'ds-ha-panel-meta' }, dshTodayRowsAll.length ? ('今日动作 ' + dshTodayRowsAll.length + ' 条 · 证据 ' + dshEvidenceToday + ' 条 · 点击查看详情') : '今日暂无'),
          ),
          dshTodayRows.length
            ? h('div', { className: 'ds-ha-feed' }, dshTodayRows.map((e, idx) => h('button', {
              type: 'button',
              className: 'ds-ha-feed-row',
              key: eventKey(e) + '-' + idx,
              title: '点击查看测试事件详情',
              onClick: () => {
                setSelectedFindingId('')
                setSelectedEventKey(eventKey(e))
              },
            },
              h('div', { className: 'ds-ha-feed-meta' },
                h('span', { className: 'ds-ha-feed-time' }, timelineStamp(e) || e.ts || ''),
                e.kind ? h('span', { className: 'ds-ha-feed-kind' }, eventKindLabel(e.kind)) : null,
              ),
              h('div', { className: 'ds-ha-feed-text' }, cleanEventText(e) || '（无描述）'),
            )))
            : h('div', { className: 'ds-ha-empty' }, '今天暂无 DSH 回写。让 DSH Worker 在 Planner 派单后调用 armament_attach 绑定、armament_record / armament_finish 后，这里会显示今日测试记录。'),
          dshDoneToday.length ? h('div', { className: 'ds-ha-pill-row' },
            dshDoneToday.slice(0, 3).map(i => h('span', { className: 'ds-ha-pill ok', key: i.id }, '已完成 ' + i.id + ' · ' + (i.verdict || '已收尾')))
          ) : null,
        )

        const intentsPanel = h('section', { className: 'ds-ha-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('h3', { className: 'ds-ha-panel-title' }, '意图队列'),
            h('span', { className: 'ds-ha-panel-meta' }, '共 ' + sortedIntents.length + ' 条 · 显示前 ' + Math.min(8, sortedIntents.length) + ' 条'),
          ),
          sortedIntents.length
            ? h('div', { className: 'ds-ha-list' }, sortedIntents.slice(0, 8).map(i => {
              return h('div', { className: 'ds-ha-row', key: i.id },
                h('div', { className: 'ds-ha-intent-head' },
                  h(Tag, { tone: intentTone(i.status, i.status_cn) }, i.status_cn || i.status || '未知'),
                  h('span', { className: 'ds-ha-intent-id' }, i.id),
                  i.test_class ? h('span', { className: 'ds-ha-panel-meta' }, i.test_class) : null,
                  i.owner ? h('span', { className: 'ds-ha-panel-meta', style: { marginLeft: 'auto' } }, i.owner) : null,
                ),
                h('div', { className: 'ds-ha-row-sub' }, i.summary || '（无摘要）'),
                i.paused_reason ? h('div', { className: 'ds-ha-row-sub dim' }, '暂停原因：' + i.paused_reason) : null,
                i.quarantine_reason ? h('div', { className: 'ds-ha-row-sub dim' }, '隔离原因：' + i.quarantine_reason) : null,
              )
            }))
            : h('div', { className: 'ds-ha-empty' }, '当前没有意图'),
        )

        const goalsPanel = h('section', { className: 'ds-ha-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('h3', { className: 'ds-ha-panel-title' }, '目标'),
            h('span', { className: 'ds-ha-panel-meta' }, (snap.goals || []).length + ' 个'),
          ),
          (snap.goals || []).length
            ? h('div', { className: 'ds-ha-list' }, snap.goals.slice(0, 5).map(g => h('div', { className: 'ds-ha-row', key: g.id },
              h('div', { className: 'ds-ha-row-top' },
                h('div', { className: 'ds-ha-row-title' }, g.text || g.id),
                h(Tag, { tone: g.state === 'open' ? 'info' : '' }, g.state_cn || g.state || '未知'),
              ),
              h('div', { className: 'ds-ha-row-sub dim' }, '发现 ' + g.linked_findings + ' · 运行意图 ' + g.running_intents + (g.metric ? ' · ' + g.metric : '')),
            )))
            : h('div', { className: 'ds-ha-empty' }, '没有任务目标'),
        )

        const timelinePanel = h('section', { className: 'ds-ha-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('h3', { className: 'ds-ha-panel-title' }, '近期时间线'),
            h('span', { className: 'ds-ha-panel-meta' }, '最近 ' + (snap.timeline || []).length + ' 条'),
          ),
          (snap.timeline || []).length
            ? h('div', { className: 'ds-ha-list' }, snap.timeline.slice().reverse().slice(0, 8).map((e, idx) => h('div', { className: 'ds-ha-timeline-row', key: idx },
              h('span', { className: 'ds-ha-timeline-ts' }, timelineStamp(e)),
              h('span', { className: 'ds-ha-timeline-text' }, cleanEventText(e) || e.text || ''),
            )))
            : h('div', { className: 'ds-ha-empty' }, '暂无时间线'),
        )

        const tasksPanel = h('div', { className: 'ds-ha-main' },
          h('div', { className: 'ds-ha-col' },
            todayPanel,
            intentsPanel,
          ),
          h('div', { className: 'ds-ha-col' },
            goalsPanel,
            timelinePanel,
          ),
        )

        const proxySection = h('section', { className: 'ds-ha-panel ds-ha-proxy-panel' },
          h('div', { className: 'ds-ha-panel-head' },
            h('div', { className: 'ds-ha-panel-heading' },
              h('h3', { className: 'ds-ha-panel-title' }, '代理池'),
              h('span', { className: 'ds-ha-panel-meta' }, '全局共享 · 默认：' + defaultEgressLabel + ' · 共 ' + proxyList.length + ' 个'),
            ),
            h('div', { style: { display: 'flex', gap: '6px', flexWrap: 'wrap' } },
              h('button', { type: 'button', className: 'ds-ha-btn', disabled: proxyBusy, onClick: openAddProxyDialog }, '+ 添加代理'),
              h('button', {
                type: 'button',
                className: 'ds-ha-btn' + (proxyPool.default_id === 'direct' ? ' is-primary' : ''),
                disabled: proxyBusy || proxyPool.default_id === 'direct',
                onClick: () => proxyAction('set_default', { id: 'direct' }),
              }, '默认直连'),
            ),
          ),
          proxyNotice ? h('div', { className: 'ds-ha-campaign-hint' }, proxyNotice) : null,
          proxyError ? h('div', { className: 'ds-ha-campaign-warning danger' }, proxyError) : null,
          !proxyList.length
            ? h('div', { className: 'ds-ha-empty' }, '尚未配置代理：Worker 默认直连；添加代理后可设为默认出口，Worker 也可在 armament_exec 用 proxy 参数临时选代理或直连。')
            : h('div', { className: 'ds-ha-list' }, proxyList.map(p => {
              const isDefault = proxyPool.default_id === p.id
              const checkOk = p.last_check_ok === true
              const checkFail = Boolean(p.last_check_at) && p.last_check_ok === false
              const checkLabel = checkOk ? '测试可用' : (checkFail ? '测试失败' : '未测试')
              return h('div', { className: 'ds-ha-row', key: p.id },
                h('div', { className: 'ds-ha-row-top' },
                  h('div', { className: 'ds-ha-row-title' },
                    (p.name || p.id) + ' ',
                    isDefault ? h(Tag, { tone: 'info' }, '默认') : null,
                    p.enabled === false ? h(Tag, { tone: 'danger' }, '已禁用') : null,
                    h(Tag, { tone: checkOk ? 'ok' : (checkFail ? 'danger' : '') }, checkLabel),
                  ),
                  h('div', { style: { display: 'flex', gap: '4px', flexWrap: 'wrap' } },
                    !isDefault && p.enabled !== false ? h('button', {
                      type: 'button', className: 'ds-ha-btn', disabled: proxyBusy,
                      onClick: () => proxyAction('set_default', { id: p.id }),
                    }, '设为默认') : null,
                    h('button', { type: 'button', className: 'ds-ha-btn', disabled: proxyBusy, onClick: () => proxyAction('test', { id: p.id }) }, '测试'),
                    h('button', { type: 'button', className: 'ds-ha-btn', disabled: proxyBusy, onClick: () => openEditProxyDialog(p) }, '编辑'),
                    h('button', {
                      type: 'button', className: 'ds-ha-btn is-danger', disabled: proxyBusy,
                      onClick: () => proxyAction('delete', { id: p.id }),
                    }, '删除'),
                  ),
                ),
                h('div', { className: 'ds-ha-row-sub' }, (p.display_url || p.id) + (p.protocol ? ' · ' + p.protocol : '')),
                p.note ? h('div', { className: 'ds-ha-row-sub dim' }, p.note) : null,
                p.last_check_error ? h('div', { className: 'ds-ha-row-sub dim' }, '最近测试错误：' + p.last_check_error) : null,
              )
            })),
        )

        const configPanel = h('div', { className: 'ds-ha-stack' },
          proxySection,
          renderRubricsPanel(),
        )

        const activeContent = activeTab === 'findings'
          ? findingsPanel
          : activeTab === 'tasks'
            ? tasksPanel
            : activeTab === 'config'
              ? configPanel
              : overviewPanel

        return h(React.Fragment, null,
          tabBar,
          h('div', {
            className: 'ds-ha-tabpanel',
            role: 'tabpanel',
            id: 'ds-ha-tabpanel-' + activeTab,
            'aria-labelledby': 'ds-ha-tab-' + activeTab,
            tabIndex: 0,
          }, activeContent),
          debug.next_action ? h('div', { className: 'ds-ha-next-action' }, '下一步提示：' + debug.next_action) : null,
        )
      }

      const renderFindingModal = () => {
        if (!selectedFinding) return null
        const f = selectedFinding
        const closeFinding = () => { setSelectedFindingId(''); setGradeError('') }
        const grade = f.rubric_grade && typeof f.rubric_grade === 'object' ? f.rubric_grade : null
        const gradeSevLabel = { critical: '严重', high: '高危', medium: '中危', low: '低危', none: '暂不收录' }
        const meta = []
        const addMeta = (label, value) => {
          if (value !== undefined && value !== null && String(value).trim() !== '') meta.push({ label, value: String(value) })
        }
        addMeta('状态', f.state_cn || f.state)
        addMeta('评级', f.grade || f.severity_cn || f.severity)
        addMeta('类型', [f.category, f.test_class_cn].filter(Boolean).join(' · '))
        addMeta('CWE', f.cwe)
        addMeta('结论', f.conclusion)
        addMeta('端点', f.endpoint)
        addMeta('参数', f.param)
        addMeta('证据数', f.evidence_count ? String(f.evidence_count) : '')
        addMeta('更新时间', f.updated_at || f.time)
        return h('div', { className: 'ds-ha-modal-mask', onClick: closeFinding },
          h('div', {
            className: 'ds-ha-modal',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': '漏洞详情',
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: severityTone(f.severity_cn || f.severity) }, (f.severity_cn || f.severity || '未知') + (f.reportable ? ' · 可报告' : '')),
                  h('span', { className: 'ds-ha-intent-id' }, f.id),
                ),
                h('h3', { className: 'ds-ha-modal-title' }, f.title || f.id),
              ),
              h('button', { type: 'button', className: 'ds-ha-modal-close', onClick: closeFinding, 'aria-label': '关闭漏洞详情' }, '×'),
            ),
            h('div', { className: 'ds-ha-modal-body' },
              h('div', { className: 'ds-ha-modal-section-label' }, '漏洞摘要'),
              h('p', { className: 'ds-ha-modal-summary' }, f.summary || '暂无摘要'),
              meta.length ? h('div', { className: 'ds-ha-detail-grid' }, meta.map(item => h('div', { className: 'ds-ha-detail-item', key: item.label },
                h('div', { className: 'ds-ha-detail-label' }, item.label),
                h('div', { className: 'ds-ha-detail-value' }, item.value),
              ))) : null,
              (f.reportable_reasons || []).length ? h('div', { className: 'ds-ha-detail-block' },
                h('div', { className: 'ds-ha-detail-label' }, '报告依据'),
                h('ul', null, f.reportable_reasons.map((x, idx) => h('li', { key: idx }, x))),
              ) : null,
              (f.missing_segments || []).length ? h('div', { className: 'ds-ha-detail-block' },
                h('div', { className: 'ds-ha-detail-label' }, '缺失段'),
                h('ul', null, f.missing_segments.map((x, idx) => h('li', { key: idx }, x))),
              ) : null,
              f.missing_fix ? h('div', { className: 'ds-ha-detail-block' },
                h('div', { className: 'ds-ha-detail-label' }, '修复缺口'),
                h('p', null, f.missing_fix),
              ) : null,
              h('div', { className: 'ds-ha-detail-block' },
                h('div', { className: 'ds-ha-detail-label' }, 'AI 评级（结果覆盖当前正式定级）'),
                grade ? h('div', { className: 'ds-ha-grade-card' },
                  h('div', { className: 'ds-ha-row-top' },
                    h('div', { className: 'ds-ha-row-title' },
                      (grade.rubric_name || grade.rubric_id || '评分手册') + ' · ' + (gradeSevLabel[grade.severity] || grade.severity || '未定级'),
                    ),
                    h('span', { className: 'ds-ha-panel-meta' }, '总分 ' + (grade.total_score ?? 0)),
                  ),
                  (grade.matched || []).length
                    ? h('div', { style: { marginTop: '6px' } }, (grade.matched || []).map((m, idx) => h('div', { key: idx, className: 'ds-ha-row-sub' },
                      h('strong', null, m.code + ' ' + (m.title || '') + '（' + m.score + ' 分）'),
                      h('div', { className: 'ds-ha-row-sub dim' }, m.reason || ''),
                    )))
                    : h('div', { className: 'ds-ha-row-sub dim', style: { marginTop: '6px' } }, '未命中任何条目'),
                  grade.basis ? h('div', { className: 'ds-ha-row-sub', style: { marginTop: '6px' } }, '依据：' + grade.basis) : null,
                  h('div', { className: 'ds-ha-row-sub dim', style: { marginTop: '6px' } },
                    [
                      grade.model && (grade.model.provider || grade.model.model) ? ('模型：' + [grade.model.provider, grade.model.model].filter(Boolean).join('/')) : '',
                      grade.graded_at ? ('时间：' + grade.graded_at) : '',
                    ].filter(Boolean).join(' · '),
                  ),
                ) : h('p', { className: 'ds-ha-modal-summary' }, '尚无 AI 评级结果。点击下方按钮，由 DSH 已配置模型按当前默认评分手册独立识别，并覆盖当前正式定级。'),
                h('div', { style: { display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px', marginTop: '8px' } },
                  h('button', {
                    type: 'button',
                    className: 'ds-ha-btn is-primary',
                    disabled: gradeBusyId === f.id,
                    onClick: () => gradeFinding(f.id),
                  }, gradeBusyId === f.id ? 'AI 评级中…' : (grade ? '重新 AI 评级' : 'AI 评级')),
                  h('span', { className: 'ds-ha-panel-meta' }, '使用 DSH 当前模型 · 结果覆盖当前定级'),
                ),
                gradeError ? h('div', { className: 'ds-ha-campaign-warning danger' }, gradeError) : null,
              ),
            ),
            h('div', { className: 'ds-ha-modal-foot' },
              h('span', { className: 'ds-ha-panel-meta' }, '来自 Armament 确认发现快照 · Esc 关闭'),
              h('button', { type: 'button', className: 'ds-ha-btn-ghost', onClick: closeFinding }, '关闭'),
            ),
          ),
        )
      }

      const renderEventModal = () => {
        if (!selectedEvent) return null
        const e = selectedEvent
        const rel = selectedEventIntent
        const meta = []
        const addMeta = (label, value) => {
          if (value !== undefined && value !== null && String(value).trim() !== '') meta.push({ label, value: String(value) })
        }
        addMeta('发生时间', fmtFullDateTime(e.ts_iso) || e.ts || '未知')
        addMeta('事件类型', eventKindLabel(e.kind) ? eventKindLabel(e.kind) + (e.kind ? ' · ' + e.kind : '') : (e.kind || '未知'))
        addMeta('操作者', e.actor || '未知')
        const close = () => setSelectedEventKey('')
        return h('div', { className: 'ds-ha-modal-mask', onClick: close },
          h('div', {
            className: 'ds-ha-modal is-event',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': '测试事件详情',
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: 'info' }, eventKindLabel(e.kind) || '测试事件'),
                  h('span', { className: 'ds-ha-panel-meta' }, timelineStamp(e) || e.ts || ''),
                ),
                h('h3', { className: 'ds-ha-modal-title' }, 'DSH 测试事件详情'),
              ),
              h('button', { type: 'button', className: 'ds-ha-modal-close', onClick: close, 'aria-label': '关闭测试事件详情' }, '×'),
            ),
            h('div', { className: 'ds-ha-modal-body' },
              h('div', { className: 'ds-ha-modal-section-label' }, '事件内容'),
              h('p', { className: 'ds-ha-modal-summary' }, cleanEventText(e) || '（无描述）'),
              meta.length ? h('div', { className: 'ds-ha-detail-grid' }, meta.map(item => h('div', { className: 'ds-ha-detail-item', key: item.label },
                h('div', { className: 'ds-ha-detail-label' }, item.label),
                h('div', { className: 'ds-ha-detail-value' }, item.value),
              ))) : null,
              rel ? h('div', { className: 'ds-ha-detail-block' },
                h('div', { className: 'ds-ha-event-intent-head' },
                  h('span', { className: 'ds-ha-detail-label' }, '关联意图'),
                  h(Tag, { tone: intentTone(rel.status, rel.status_cn) }, rel.status_cn || rel.status || '未知'),
                  h('span', { className: 'ds-ha-intent-id' }, rel.id),
                  rel.test_class ? h('span', { className: 'ds-ha-panel-meta' }, rel.test_class) : null,
                ),
                h('p', { className: 'ds-ha-modal-summary' }, rel.summary || '（无摘要）'),
                h('div', { className: 'ds-ha-detail-grid' },
                  (() => {
                    const intentMeta = []
                    const addIntentMeta = (label, value) => {
                      if (value !== undefined && value !== null && String(value).trim() !== '') intentMeta.push({ label, value: String(value) })
                    }
                    addIntentMeta('负责人', rel.owner || '未领取')
                    addIntentMeta('结论', rel.verdict)
                    addIntentMeta('完成时间', fmtFullDateTime(rel.completed_at))
                    addIntentMeta('更新时间', fmtFullDateTime(rel.updated_at))
                    addIntentMeta('暂停原因', rel.paused_reason)
                    return intentMeta.map(item => h('div', { className: 'ds-ha-detail-item', key: item.label },
                      h('div', { className: 'ds-ha-detail-label' }, item.label),
                      h('div', { className: 'ds-ha-detail-value' }, item.value),
                    ))
                  })(),
                ),
              ) : null,
            ),
            h('div', { className: 'ds-ha-modal-foot' },
              h('span', { className: 'ds-ha-panel-meta' }, '来自 Armament 时间线快照 · Esc 关闭'),
              h('button', { type: 'button', className: 'ds-ha-btn-ghost', onClick: close }, '关闭'),
            ),
          ),
        )
      }

      const renderUpdateModal = () => {
        if (!updateDialogOpen) return null
        const current = updateCurrent || '—'
        const latest = updateLatest
        const errorText = updateNotice || (updateInfo && updateInfo.error) || (updateInfo && updateInfo.phase === 'error' ? updateInfo.message : '')
        const applying = updateUpdating
        const checking = updateChecking
        const done = updateDone
        const available = updateAvailable
        const failed = Boolean(errorText) && !applying && !checking && !done
        const applyFailed = failed && (updateAction === 'apply' || /^更新失败/.test(String(errorText || '')))
        const releaseNotes = updateInfo && Array.isArray(updateInfo.release_notes)
          ? updateInfo.release_notes.filter(x => typeof x === 'string' && x.trim())
          : []
        const releaseTitle = (updateInfo && updateInfo.release_title) || ''
        const releaseDate = (updateInfo && updateInfo.release_date) || ''
        const releaseUrl = (updateInfo && updateInfo.release_url)
          || ((updateInfo && updateInfo.repo_url) ? updateInfo.repo_url + '/blob/main/CHANGELOG.md' : '')
        const summary = updateInfo && Array.isArray(updateInfo.upgrade_summary) && updateInfo.upgrade_summary.length
          ? updateInfo.upgrade_summary
          : ['从 GitHub 官方仓库下载最新源码包并校验版本与必要文件', '安装前自动备份当前版本，安装失败将尝试回滚', '只更新插件程序文件，保留项目数据、配置与会话绑定', '安装完成后需完全退出并重启 DSH 才会生效']
        const progress = Math.max(0, Math.min(100, Number((updateInfo && updateInfo.progress) || 0)))
        const stateKey = applying ? 'updating' : checking ? 'checking' : done ? 'done' : failed ? 'error' : available ? 'available' : 'up_to_date'
        const close = () => {
          if (applying) return
          setUpdateDialogOpen(false)
        }
        const tagText = stateKey === 'updating'
          ? ('升级中 ' + progress + '%')
          : stateKey === 'checking'
            ? '检查中'
            : stateKey === 'done'
              ? '更新完成'
              : stateKey === 'error'
                ? '失败'
                : stateKey === 'available'
                  ? '发现更新'
                  : '已是最新'
        const tagTone = stateKey === 'done' || stateKey === 'up_to_date' ? 'ok' : stateKey === 'error' ? 'danger' : stateKey === 'available' || stateKey === 'updating' ? 'info' : ''
        const title = stateKey === 'updating'
          ? ('正在升级到 v' + (latest || '最新版本'))
          : stateKey === 'checking'
            ? '正在检查更新'
            : stateKey === 'done'
              ? '更新完成'
              : stateKey === 'error'
                ? (applyFailed ? '升级未完成' : '检查更新失败')
                : stateKey === 'available'
                  ? ('发现新版本' + (latest ? ' v' + latest : ''))
                  : '当前已是最新版本'
        const body = []
        body.push(h('div', { className: 'ds-ha-update-hero', key: 'hero' },
          h('div', { className: 'ds-ha-update-hero-side' },
            h('div', { className: 'ds-ha-update-hero-label' }, '当前版本'),
            h('div', { className: 'ds-ha-update-hero-num' }, current ? 'v' + current : '—'),
          ),
          h('span', { className: 'ds-ha-update-hero-arrow' }, '→'),
          h('div', { className: 'ds-ha-update-hero-side right' },
            h('div', { className: 'ds-ha-update-hero-label' }, '最新版本'),
            h('div', { className: 'ds-ha-update-hero-num' + (available || done || applying ? ' is-new' : '') }, (checking && !available) ? '检查中…' : (latest ? 'v' + latest : '—')),
          ),
        ))
        const metaParts = []
        if (stateKey !== 'checking' && releaseDate) metaParts.push('发布日期 ' + releaseDate)
        if (stateKey !== 'checking' && updateInfo && updateInfo.source) metaParts.push('来源 GitHub · ' + (updateInfo.source === 'raw' ? 'raw 回退' : 'API'))
        if (metaParts.length) {
          body.push(h('div', { className: 'ds-ha-update-meta', key: 'meta' }, metaParts.map((part, i) => h('span', { key: i }, part))))
        }
        if (stateKey === 'checking') {
          body.push(h('div', { className: 'ds-ha-update-banner info', key: 'banner' },
            h('span', { className: 'ds-ha-update-spinner' }),
            h('div', { className: 'ds-ha-update-banner-text' }, '正在从 GitHub 检查最新版本，请稍候…'),
          ))
        } else if (stateKey === 'updating') {
          body.push(h('div', { className: 'ds-ha-update-progress', key: 'progress' },
            h('div', { className: 'ds-ha-update-progress-head' },
              h('span', null, (updateInfo && updateInfo.message) || '正在从 GitHub 更新…'),
              h('span', { className: 'ds-ha-update-progress-pct' }, progress + '%'),
            ),
            h('div', { className: 'ds-ha-update-progress-track' },
              h('div', { className: 'ds-ha-update-progress-fill', style: { width: progress + '%' } }),
            ),
          ))
        } else if (stateKey === 'done') {
          const doneVersion = latest || current
          body.push(h('div', { className: 'ds-ha-update-banner ok', key: 'done' },
            h('span', { className: 'ds-ha-update-done-dot' }, '✓'),
            h('div', { className: 'ds-ha-update-banner-text' },
              h('div', null, '新版本 v' + doneVersion + ' 已安装，重启 DSH 后生效'),
              h('div', { className: 'ds-ha-update-banner-sub' }, '当前运行中的窗口仍在使用旧版本代码，请完全退出并重新打开 DSH。项目数据与配置已保留。'),
            ),
          ))
        } else if (stateKey === 'error') {
          body.push(h('div', { className: 'ds-ha-update-banner err', key: 'err' },
            h('div', { className: 'ds-ha-update-banner-text' }, errorText || '操作失败，请稍后重试'),
          ))
        } else if (stateKey === 'up_to_date') {
          body.push(h('div', { className: 'ds-ha-update-banner ok', key: 'ok' },
            h('span', { className: 'ds-ha-update-done-dot' }, '✓'),
            h('div', { className: 'ds-ha-update-banner-text' },
              h('div', null, '当前已是最新版本 v' + (latest || current)),
              h('div', { className: 'ds-ha-update-banner-sub' }, '无需升级，可以继续使用当前版本。'),
            ),
          ))
        }
        if (stateKey === 'available') {
          body.push(h('div', { className: 'ds-ha-update-block', key: 'notes' },
            h('div', { className: 'ds-ha-update-block-head' },
              h('span', { className: 'ds-ha-update-block-title' }, '本次更新内容'),
              releaseUrl ? h('a', { className: 'ds-ha-update-link', href: releaseUrl, target: '_blank', rel: 'noreferrer' }, '查看完整更新日志 ↗') : null,
            ),
            releaseTitle ? h('div', { className: 'ds-ha-update-release-title' }, releaseTitle) : null,
            releaseNotes.length
              ? h('ul', { className: 'ds-ha-update-list' }, releaseNotes.map((note, idx) => h('li', { key: idx }, note)))
              : h('div', { className: 'ds-ha-update-banner info', style: { marginTop: '6px' } },
                h('div', { className: 'ds-ha-update-banner-text' }, '新版本' + (latest ? ' v' + latest : '') + ' 的详细变更请查看仓库 CHANGELOG.md。'),
              ),
          ))
          body.push(h('div', { className: 'ds-ha-update-block', key: 'summary' },
            h('div', { className: 'ds-ha-update-block-head' }, h('span', { className: 'ds-ha-update-block-title' }, '升级说明')),
            h('ul', { className: 'ds-ha-update-list is-check' }, summary.map((item, idx) => h('li', { key: idx }, item))),
          ))
        }
        let actions = null
        if (stateKey === 'checking') {
          actions = h('div', { className: 'ds-ha-update-actions', key: 'actions' },
            h('span', { className: 'ds-ha-update-actions-note' }, '正在连接 GitHub 获取最新版本信息'),
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn', onClick: close }, '取消'),
          )
        } else if (stateKey === 'updating') {
          actions = h('div', { className: 'ds-ha-update-actions', key: 'actions' },
            h('span', { className: 'ds-ha-update-actions-note' }, '请保持 DSH 运行，升级完成后重启生效'),
          )
        } else if (stateKey === 'available') {
          actions = h('div', { className: 'ds-ha-update-actions', key: 'actions' },
            h('span', { className: 'ds-ha-update-actions-note' }, '更新完成后需要重启 DSH 生效'),
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn', onClick: close }, '暂不升级'),
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn primary', onClick: applyUpdate }, '立即升级'),
          )
        } else if (stateKey === 'done' || stateKey === 'up_to_date') {
          actions = h('div', { className: 'ds-ha-update-actions', key: 'actions' },
            h('span', { className: 'ds-ha-update-actions-note' }, stateKey === 'done' ? '更新已完成，随时可以重启 DSH' : ('检查时间 ' + (fmtShortDateTime(updateInfo && updateInfo.checked_at) || '刚刚'))),
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn primary', onClick: close }, '知道了'),
          )
        } else if (stateKey === 'error') {
          actions = h('div', { className: 'ds-ha-update-actions', key: 'actions' },
            h('span', { className: 'ds-ha-update-actions-note' }, applyFailed ? '原版本未被破坏，可稍后重试' : '请检查网络或 GitHub 访问后重试'),
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn', onClick: close }, '关闭'),
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn primary', onClick: applyFailed ? applyUpdate : checkUpdate }, applyFailed ? '重试升级' : '重试检查'),
          )
        } else {
          actions = h('div', { className: 'ds-ha-update-actions', key: 'actions' },
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn', onClick: close }, '关闭'),
            h('button', { type: 'button', className: 'ds-ha-upgrade-btn primary', onClick: checkUpdate }, '检查更新'),
          )
        }
        return h('div', { className: 'ds-ha-modal-mask', onClick: close },
          h('div', {
            className: 'ds-ha-modal is-update',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': '插件更新',
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: tagTone }, tagText),
                  h('span', { className: 'ds-ha-panel-meta' }, 'dsh-armament 插件更新'),
                ),
                h('h3', { className: 'ds-ha-modal-title' }, title),
              ),
              applying ? null : h('button', { type: 'button', className: 'ds-ha-modal-close', onClick: close, 'aria-label': '关闭更新弹窗' }, '×'),
            ),
            h('div', { className: 'ds-ha-modal-body' }, body),
            actions,
          ),
        )
      }

      const renderDeleteTargetModal = () => {
        if (!deleteQueue.length) return null
        const deleting = deleteBusy
        const count = deleteQueue.length
        const batch = count > 1
        const close = () => {
          if (deleting) return
          setDeleteQueue([])
          setDeleteError('')
        }
        return h('div', { className: 'ds-ha-modal-mask', onClick: close },
          h('div', {
            className: 'ds-ha-modal is-delete-target',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': batch ? '确认批量删除项目' : '确认删除项目',
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: 'danger' }, batch ? `批量删除 ${count} 个项目` : '删除项目'),
                ),
                h('h3', { className: 'ds-ha-modal-title' }, batch ? `确认删除这 ${count} 个项目？` : '确认删除这个项目？'),
              ),
              deleting ? null : h('button', { type: 'button', className: 'ds-ha-modal-close', onClick: close, 'aria-label': '关闭删除确认' }, '×'),
            ),
            h('div', { className: 'ds-ha-modal-body' },
              batch
                ? h('div', { className: 'ds-ha-delete-list' }, deleteQueue.map(name => h('div', { className: 'ds-ha-delete-list-item', key: name }, name)))
                : h('p', { className: 'ds-ha-delete-text' },
                  '确定要删除项目「',
                  h('span', { className: 'ds-ha-delete-name' }, deleteQueue[0]),
                  '」吗？',
                ),
              h('div', { className: 'ds-ha-delete-note' },
                '项目会先移到 Armament 回收站（可从仪表盘回收站恢复），对应的会话绑定与自动派单会一并解除。'
                + (batch ? ' 仍有运行中 Worker 的项目会被跳过并保留，不会影响其他项目删除。' : ''),
              ),
              deleteError ? h('div', { className: 'ds-ha-delete-error' }, deleteError) : null,
            ),
            h('div', { className: 'ds-ha-delete-actions' },
              h('button', { type: 'button', className: 'ds-ha-btn-ghost ds-ha-delete-cancel', onClick: close, disabled: deleting }, '取消'),
              h('button', { type: 'button', className: 'ds-ha-btn-danger', onClick: confirmDeleteTargets, disabled: deleting },
                deleting ? '删除中…' : (batch ? `确认删除 ${count} 个项目` : '确定')),
            ),
          ),
        )
      }

      const renderCampaignModal = () => {
        if (!campaignDialog) return null
        const close = () => {
          if (campaignBusy) return
          setCampaignDialog(null)
          setCampaignError('')
        }
        return h('div', { className: 'ds-ha-modal-mask', onClick: close },
          h('div', {
            className: 'ds-ha-modal is-campaign',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': '确认 campaign 操作',
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: campaignDialog.danger ? 'danger' : '' }, 'campaign 控制'),
                ),
                h('h3', { className: 'ds-ha-modal-title' }, campaignDialog.title || '确认操作'),
              ),
              campaignBusy ? null : h('button', { type: 'button', className: 'ds-ha-modal-close', onClick: close, 'aria-label': '关闭确认' }, '×'),
            ),
            h('div', { className: 'ds-ha-modal-body' },
              h('p', { className: 'ds-ha-delete-text' }, campaignDialog.message || '确认执行此操作？'),
              h('div', { className: 'ds-ha-delete-note' }, '操作将在你确认后执行，并写入审计日志（actor=panel）。'),
              campaignError ? h('div', { className: 'ds-ha-delete-error' }, campaignError) : null,
            ),
            h('div', { className: 'ds-ha-delete-actions' },
              h('button', { type: 'button', className: 'ds-ha-btn-ghost ds-ha-delete-cancel', onClick: close, disabled: campaignBusy }, '取消'),
              h('button', {
                type: 'button',
                className: campaignDialog.danger ? 'ds-ha-btn-danger' : 'ds-ha-btn is-primary',
                onClick: confirmCampaignAction,
                disabled: campaignBusy,
              }, campaignBusy ? '执行中…' : '确认执行'),
            ),
          ),
        )
      }

      const renderContinueModal = () => {
        const pending = snap && Array.isArray(snap.pending_continue) ? snap.pending_continue : []
        const req = pending[0]
        if (!req) return null
        return h('div', { className: 'ds-ha-modal-mask' },
          h('div', {
            className: 'ds-ha-modal is-campaign',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': 'AI 请求确认是否继续',
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: 'warn' }, '等待用户决定'),
                  req.actor ? h(Tag, null, req.actor) : null,
                  pending.length > 1 ? h(Tag, null, '还有 ' + (pending.length - 1) + ' 个待处理') : null,
                ),
                h('h3', { className: 'ds-ha-modal-title' }, 'AI 判断可能无法继续突破，是否继续？'),
              ),
            ),
            h('div', { className: 'ds-ha-modal-body' },
              req.reason ? h('p', { className: 'ds-ha-delete-text', style: { whiteSpace: 'pre-wrap' } }, req.reason) : h('p', { className: 'ds-ha-delete-text' }, 'AI 发起继续确认请求。'),
              req.progress ? h('div', { className: 'ds-ha-delete-note', style: { whiteSpace: 'pre-wrap' } }, '当前进展：' + req.progress) : null,
              req.target ? h('div', { className: 'ds-ha-delete-note' }, '目标：' + req.target) : null,
              h('div', { style: { marginTop: '10px' } },
                h('textarea', {
                  className: 'ds-ha-form-input',
                  rows: 2,
                  placeholder: '可选：给 AI 的补充指示（例如换哪个方向）',
                  value: continueNote,
                  onChange: (event) => setContinueNote(event.target.value),
                  disabled: continueBusy,
                  style: { width: '100%', boxSizing: 'border-box', resize: 'vertical' },
                }),
              ),
              continueError ? h('div', { className: 'ds-ha-delete-error' }, continueError) : null,
              h('div', { className: 'ds-ha-delete-note' }, '超时未选择将默认停止；选择“换方向”时请在备注里说明新方向（可选）。'),
            ),
            h('div', { className: 'ds-ha-delete-actions', style: { flexWrap: 'wrap' } },
              h('button', {
                type: 'button',
                className: 'ds-ha-btn is-primary',
                disabled: continueBusy,
                onClick: () => submitContinue('continue'),
              }, continueBusy ? '提交中…' : '继续执行'),
              h('button', {
                type: 'button',
                className: 'ds-ha-btn',
                disabled: continueBusy,
                onClick: () => submitContinue('redirect'),
              }, '换方向'),
              h('button', {
                type: 'button',
                className: 'ds-ha-btn-danger',
                disabled: continueBusy,
                onClick: () => submitContinue('stop'),
              }, '停止'),
            ),
          ),
        )
      }

      const renderProxyDialog = () => {
        if (!proxyDialog) return null
        const isEdit = proxyDialog.mode === 'edit'
        const patchField = (field, value) => setProxyDialog(prev => (prev ? Object.assign({}, prev, { [field]: value }) : prev))
        const closeProxyDialog = () => { if (!proxyBusy) setProxyDialog(null) }
        return h('div', { className: 'ds-ha-modal-mask', onClick: closeProxyDialog },
          h('div', {
            className: 'ds-ha-modal is-campaign',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': isEdit ? '编辑代理' : '添加代理',
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: 'info' }, '全局共享代理池'),
                ),
                h('h3', { className: 'ds-ha-modal-title' }, isEdit ? '编辑代理' : '添加代理'),
              ),
              proxyBusy ? null : h('button', { type: 'button', className: 'ds-ha-modal-close', onClick: closeProxyDialog, 'aria-label': '关闭代理弹窗' }, '×'),
            ),
            h('div', { className: 'ds-ha-modal-body' },
              h('div', { className: 'ds-ha-delete-note' }, '支持 http://、https://、socks5://、socks5h://、socks4://；全局共享，所有项目 Worker 默认走默认出口。'),
              h('div', { style: { marginTop: '10px' } },
                h('div', { className: 'ds-ha-modal-section-label' }, '名称（可选）'),
                h('input', {
                  className: 'ds-ha-form-input',
                  type: 'text',
                  placeholder: '例如：家宽出口 A',
                  value: proxyDialog.name || '',
                  onChange: (event) => patchField('name', event.target.value),
                  disabled: proxyBusy,
                  style: { width: '100%', boxSizing: 'border-box' },
                }),
              ),
              h('div', { style: { marginTop: '10px' } },
                h('div', { className: 'ds-ha-modal-section-label' }, isEdit ? '代理地址（URL 不可直接修改，需要变更请删除后重建）' : '代理地址（必填）'),
                h('input', {
                  className: 'ds-ha-form-input',
                  type: 'text',
                  placeholder: 'http://127.0.0.1:7890 或 socks5://user:pass@host:1080',
                  value: proxyDialog.url || '',
                  onChange: (event) => patchField('url', event.target.value),
                  disabled: proxyBusy || isEdit,
                  style: { width: '100%', boxSizing: 'border-box' },
                }),
              ),
              h('div', { style: { marginTop: '10px' } },
                h('div', { className: 'ds-ha-modal-section-label' }, '备注（可选）'),
                h('input', {
                  className: 'ds-ha-form-input',
                  type: 'text',
                  placeholder: '用途、地区、备注等',
                  value: proxyDialog.note || '',
                  onChange: (event) => patchField('note', event.target.value),
                  disabled: proxyBusy,
                  style: { width: '100%', boxSizing: 'border-box' },
                }),
              ),
              isEdit ? h('label', { style: { display: 'flex', alignItems: 'center', gap: '6px', marginTop: '12px', fontSize: '13px' } },
                h('input', {
                  type: 'checkbox',
                  checked: proxyDialog.enabled !== false,
                  onChange: (event) => patchField('enabled', event.target.checked),
                  disabled: proxyBusy,
                }),
                '启用这个代理（禁用后 Worker 不能选择它，也不会作为默认出口）',
              ) : null,
              proxyError ? h('div', { className: 'ds-ha-delete-error' }, proxyError) : null,
            ),
            h('div', { className: 'ds-ha-delete-actions' },
              h('button', { type: 'button', className: 'ds-ha-btn-ghost ds-ha-delete-cancel', onClick: closeProxyDialog, disabled: proxyBusy }, '取消'),
              h('button', { type: 'button', className: 'ds-ha-btn is-primary', onClick: submitProxyDialog, disabled: proxyBusy }, proxyBusy ? '保存中…' : '保存'),
            ),
          ),
        )
      }

      const renderRubricEditor = () => {
        if (!rubricEditor) return null
        const isImport = rubricEditor.mode === 'import'
        const isEdit = rubricEditor.mode === 'edit'
        const closeEditor = () => { if (!rubricBusy) setRubricEditor(null) }
        const items = Array.isArray(rubricEditor.items) ? rubricEditor.items : []
        const sevOptions = [['critical', '严重 critical'], ['high', '高危 high'], ['medium', '中危 medium'], ['low', '低危 low'], ['none', '暂不收录 none']]
        return h('div', { className: 'ds-ha-modal-mask', onClick: closeEditor },
          h('div', {
            className: 'ds-ha-modal is-rubric',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-label': isImport ? '导入评分手册' : (isEdit ? '编辑评分手册' : '新建评分手册'),
            onClick: (event) => event.stopPropagation(),
          },
            h('div', { className: 'ds-ha-modal-head' },
              h('div', { className: 'ds-ha-modal-heading' },
                h('div', { className: 'ds-ha-modal-tags' },
                  h(Tag, { tone: 'info' }, '评分手册'),
                  rubricEditor.id ? h('span', { className: 'ds-ha-intent-id' }, rubricEditor.id) : null,
                ),
                h('h3', { className: 'ds-ha-modal-title' }, isImport ? '导入评分手册 JSON' : (isEdit ? '编辑评分手册' : '新建评分手册')),
              ),
              rubricBusy ? null : h('button', { type: 'button', className: 'ds-ha-modal-close', onClick: closeEditor, 'aria-label': '关闭评分手册编辑' }, '×'),
            ),
            h('div', { className: 'ds-ha-modal-body' },
              isImport
                ? h('div', null,
                  h('div', { className: 'ds-ha-delete-note' }, '粘贴评分手册 JSON（已预填可直接修改的示例模板；支持 {name, description, scoring_mode, items:[{code,title,criteria,score_min,score_max,severity,notes}]} 结构）。导入后仅保存到本机数据目录，不进入 git/npm 包。'),
                  h('div', { style: { marginTop: '10px', display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' } },
                    h('input', {
                      type: 'file',
                      accept: '.json,application/json',
                      disabled: rubricBusy,
                      onChange: (event) => {
                        const file = event.target.files && event.target.files[0]
                        if (!file) return
                        const reader = new FileReader()
                        reader.onload = () => patchRubricEditor('importText', String(reader.result || ''))
                        reader.onerror = () => setRubricError('读取文件失败：' + (file.name || ''))
                        reader.readAsText(file, 'utf-8')
                      },
                    }),
                    h('span', { className: 'ds-ha-panel-meta' }, '选择本地 JSON 文件，或直接粘贴到下方'),
                  ),
                  h('textarea', {
                    className: 'ds-ha-form-textarea',
                    style: { minHeight: '220px', marginTop: '8px' },
                    placeholder: '在此粘贴评分手册 JSON，或直接修改上方模板…',
                    value: rubricEditor.importText || '',
                    onChange: (event) => patchRubricEditor('importText', event.target.value),
                    disabled: rubricBusy,
                  }),
                  h('label', { style: { display: 'flex', alignItems: 'center', gap: '6px', marginTop: '10px', fontSize: '12px' } },
                    h('input', {
                      type: 'checkbox',
                      checked: rubricEditor.overwrite === true,
                      onChange: (event) => patchRubricEditor('overwrite', event.target.checked),
                      disabled: rubricBusy,
                    }),
                    '若同 ID 手册已存在则覆盖（不勾选时遇到同 ID 会拒绝导入）',
                  ),
                )
                : h('div', null,
                  h('div', { className: 'ds-ha-rubric-grid', style: { gridTemplateColumns: 'repeat(2, minmax(0, 1fr))' } },
                    h('label', null, '名称（必填）',
                      h('input', {
                        className: 'ds-ha-form-input', type: 'text', placeholder: '例如：EDUSRC 漏洞定级手册',
                        value: rubricEditor.name || '', disabled: rubricBusy,
                        onChange: (event) => patchRubricEditor('name', event.target.value),
                      }),
                    ),
                    h('label', null, '评分模式',
                      h('select', {
                        className: 'ds-ha-form-input', value: rubricEditor.scoring_mode === 'multi' ? 'multi' : 'single',
                        disabled: rubricBusy,
                        onChange: (event) => patchRubricEditor('scoring_mode', event.target.value),
                      },
                        h('option', { value: 'single' }, 'single · 单选最高适用（禁止累加）'),
                        h('option', { value: 'multi' }, 'multi · 多选累加（同一 code 只计一次）'),
                      ),
                    ),
                  ),
                  h('label', { style: { display: 'flex', flexDirection: 'column', gap: '3px', fontSize: '11px', color: 'var(--dsw-alias-label-tertiary)', marginTop: '8px' } }, '说明（可选）',
                    h('textarea', {
                      className: 'ds-ha-form-textarea', style: { minHeight: '54px' },
                      value: rubricEditor.description || '', disabled: rubricBusy,
                      onChange: (event) => patchRubricEditor('description', event.target.value),
                    }),
                  ),
                  h('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', marginTop: '12px' } },
                    h('div', { className: 'ds-ha-modal-section-label', style: { marginBottom: 0 } }, '评分条目（' + items.length + ' 条）'),
                    h('button', { type: 'button', className: 'ds-ha-btn', disabled: rubricBusy, onClick: addRubricItem }, '+ 新增条目'),
                  ),
                  items.length
                    ? items.map((it, index) => h('div', { className: 'ds-ha-rubric-item', key: index },
                      h('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' } },
                        h('div', { className: 'ds-ha-row-sub dim' }, '条目 #' + (index + 1)),
                        h('button', { type: 'button', className: 'ds-ha-btn is-danger', disabled: rubricBusy, onClick: () => removeRubricItem(index) }, '删除条目'),
                      ),
                      h('div', { className: 'ds-ha-rubric-grid' },
                        h('label', null, 'code',
                          h('input', {
                            className: 'ds-ha-form-input', type: 'text', placeholder: '如 S1 / H2',
                            value: it.code || '', disabled: rubricBusy,
                            onChange: (event) => patchRubricItem(index, 'code', event.target.value),
                          }),
                        ),
                        h('label', { style: { gridColumn: 'span 2' } }, 'title',
                          h('input', {
                            className: 'ds-ha-form-input', type: 'text', placeholder: '条目标题',
                            value: it.title || '', disabled: rubricBusy,
                            onChange: (event) => patchRubricItem(index, 'title', event.target.value),
                          }),
                        ),
                        h('label', null, 'severity',
                          h('select', {
                            className: 'ds-ha-form-input', value: it.severity || 'medium', disabled: rubricBusy,
                            onChange: (event) => patchRubricItem(index, 'severity', event.target.value),
                          }, sevOptions.map(opt => h('option', { key: opt[0], value: opt[0] }, opt[1]))),
                        ),
                        h('label', null, 'score_min',
                          h('input', {
                            className: 'ds-ha-form-input', type: 'number', min: 0, step: 1,
                            value: it.score_min ?? 0, disabled: rubricBusy,
                            onChange: (event) => patchRubricItem(index, 'score_min', event.target.value),
                          }),
                        ),
                        h('label', null, 'score_max',
                          h('input', {
                            className: 'ds-ha-form-input', type: 'number', min: 0, step: 1,
                            value: it.score_max ?? 0, disabled: rubricBusy,
                            onChange: (event) => patchRubricItem(index, 'score_max', event.target.value),
                          }),
                        ),
                        h('label', { style: { gridColumn: '1 / -1' } }, '判定标准 criteria',
                          h('textarea', {
                            className: 'ds-ha-form-textarea', style: { minHeight: '54px' },
                            value: it.criteria || '', disabled: rubricBusy,
                            onChange: (event) => patchRubricItem(index, 'criteria', event.target.value),
                          }),
                        ),
                        h('label', { style: { gridColumn: '1 / -1' } }, '备注 notes（可选）',
                          h('input', {
                            className: 'ds-ha-form-input', type: 'text',
                            value: it.notes || '', disabled: rubricBusy,
                            onChange: (event) => patchRubricItem(index, 'notes', event.target.value),
                          }),
                        ),
                      ),
                    ))
                    : h('div', { className: 'ds-ha-empty' }, '至少需要 1 个评分条目'),
                ),
              rubricError ? h('div', { className: 'ds-ha-delete-error' }, rubricError) : null,
            ),
            h('div', { className: 'ds-ha-delete-actions' },
              h('button', { type: 'button', className: 'ds-ha-btn-ghost ds-ha-delete-cancel', disabled: rubricBusy, onClick: closeEditor }, '取消'),
              h('button', { type: 'button', className: 'ds-ha-btn is-primary', disabled: rubricBusy, onClick: submitRubricEditor },
                rubricBusy ? '处理中…' : (isImport ? '导入' : '保存')),
            ),
          ),
        )
      }

      const updateCurrent = String((updateInfo && updateInfo.current_version) || (health && health.version) || '')
      const updateLatest = updateInfo && updateInfo.latest_version ? String(updateInfo.latest_version) : ''
      const updateChecking = Boolean(updateInfo && updateInfo.checking)
      const updateUpdating = Boolean(updateInfo && updateInfo.updating)
      const updateDone = Boolean(updateInfo && updateInfo.restart_required)
      const updateAvailable = Boolean(updateInfo && updateInfo.update_available)
      const updateFailed = Boolean((updateInfo && updateInfo.error) || updateNotice)
      const updateErrorText = updateNotice || (updateInfo && updateInfo.error) || (updateInfo && updateInfo.phase === 'error' ? updateInfo.message : '')
      const renderUpdateBox = () => {
        if (!updateInfo && !updateCurrent) return null
        let button = null
        let note = null
        if (updateUpdating) {
          button = h('button', { type: 'button', className: 'ds-ha-update-btn primary', disabled: true },
            '更新中' + (updateInfo && updateInfo.progress ? ' ' + updateInfo.progress + '%' : '…'))
          note = h('span', { className: 'ds-ha-update-note' }, (updateInfo && updateInfo.message) || '正在从 GitHub 拉取…')
        } else if (updateChecking) {
          button = h('button', { type: 'button', className: 'ds-ha-update-btn', disabled: true }, '检查中…')
        } else if (updateDone) {
          note = h('span', { className: 'ds-ha-update-note' }, (updateInfo && updateInfo.message) || '已更新，重启 DSH 后生效')
          button = h('button', { type: 'button', className: 'ds-ha-update-btn', onClick: openUpdateDialog, title: '查看更新结果' }, '查看结果')
        } else if (updateAvailable) {
          if (!updateFailed) note = h('span', { className: 'ds-ha-update-note' }, '发现新版本')
          button = h('button', { type: 'button', className: 'ds-ha-update-btn primary', onClick: openUpdateDialog, title: '查看更新摘要并选择是否升级' }, '查看更新')
        } else {
          button = h('button', { type: 'button', className: 'ds-ha-update-btn', onClick: checkUpdate }, '检查更新')
        }
        if (!note && updateFailed && !updateChecking) {
          note = h('span', { className: 'ds-ha-update-err', title: updateErrorText }, updateErrorText)
        }
        return h('div', { className: 'ds-ha-update', title: (updateInfo && updateInfo.message) || updateErrorText || '' },
          h('span', { className: 'ds-ha-update-versions' },
            h('span', null, '当前 ', h('strong', null, updateCurrent ? 'v' + updateCurrent : '—')),
            h('span', { className: 'ds-ha-update-arrow' }, '→'),
            h('span', { className: updateAvailable ? 'ds-ha-update-new' : '' },
              updateLatest ? '最新 v' + updateLatest : (updateChecking ? '正在获取最新版本…' : '最新版本未获取')),
          ),
          note,
          button,
        )
      }

      const targetOptionLabel = (t) => t.name + (t.current ? '（当前）' : '') + (t.last_active ? ' · ' + fmtShortDateTime(t.last_active) + ' 更新' : '')
      const selectorVisible = targets.length > 0
      const currentTargetLabel = target ? (targetMeta ? targetOptionLabel(targetMeta) : target) : (sessionId ? '选择已有项目…' : '选择项目…')
      const canDeleteTargets = Boolean(health && health.allow_control)

      return h('div', { className: 'ds-ha-root', 'data-conversation-overscroll': 'none' },
        h('style', null, CSS),
        h('div', { className: 'ds-ha-inner' },
          h('div', { className: 'ds-ha-head' },
            h('div', { className: 'ds-ha-head-top' },
              h('div', null,
                h('h2', { className: 'ds-ha-title' }, 'Armament 控制台'),
                h('p', { className: 'ds-ha-sub' },
                  snap
                    ? ((snap.project && snap.project.name ? snap.project.name + ' · ' : '') + (snap.project && (snap.project.campaign_status_cn || snap.project.campaign_status) || '状态未知') + (snap.project && snap.project.is_stale ? ' · 数据可能已过期' : '') + (targetMeta && targetMeta.last_active ? ' · 最近更新 ' + fmtShortDateTime(targetMeta.last_active) : ''))
                    : '连接本地 Armament 仪表盘，查看目标任务实时态势',
                ),
              ),
              renderUpdateBox(),
            ),
            h('div', { className: 'ds-ha-controls' },
              health ? h('span', { className: 'ds-ha-status-inline ' + (health.ok ? 'ok' : 'err') },
                h('span', { className: 'ds-ha-dot ' + (health.ok ? 'is-online' : 'is-offline') }),
                health.ok ? '仪表盘在线' : '仪表盘离线',
              ) : null,
              h('span', { className: 'ds-ha-panel-meta' }, health && health.allow_control ? '控制需对话审批' : '只读视图'),
              selectorVisible ? h('div', { className: 'ds-ha-target-picker', ref: targetPickerRef },
                h('button', {
                  type: 'button',
                  className: 'ds-ha-select ds-ha-target-trigger',
                  onClick: () => setTargetMenuOpen(open => !open),
                  'aria-haspopup': 'listbox',
                  'aria-expanded': targetMenuOpen ? 'true' : 'false',
                  'aria-label': '选择 Armament 目标',
                  disabled: deleteBusy,
                },
                  h('span', { className: 'ds-ha-target-trigger-label' }, currentTargetLabel),
                  h('span', { className: 'ds-ha-target-trigger-caret' }, targetMenuOpen ? '▴' : '▾'),
                ),
                targetMenuOpen ? h('div', { className: 'ds-ha-target-menu', role: 'listbox', 'aria-label': 'Armament 目标项目' },
                  h('div', { className: 'ds-ha-target-menubar' },
                    h('span', { className: 'ds-ha-target-menucount' },
                      bulkTargetMode ? `已选 ${bulkSelected.length}/${targets.length}` : `${targets.length} 个项目`),
                    h('div', { className: 'ds-ha-target-menuactions' },
                      bulkTargetMode ? [
                        h('button', {
                          type: 'button', key: 'all', className: 'ds-ha-target-link',
                          onClick: toggleBulkAllTargets,
                        }, targets.length > 0 && targets.every(t => bulkSelected.includes(t.name)) ? '取消全选' : '全选'),
                        h('button', {
                          type: 'button', key: 'del', className: 'ds-ha-target-bulkdel',
                          disabled: !bulkSelected.length || deleteBusy,
                          onClick: openBulkDeleteDialog,
                        }, `删除所选${bulkSelected.length ? ' (' + bulkSelected.length + ')' : ''}`),
                        h('button', {
                          type: 'button', key: 'done', className: 'ds-ha-target-link',
                          onClick: () => { setBulkTargetMode(false); setBulkSelected([]) },
                        }, '完成'),
                      ] : (canDeleteTargets ? h('button', {
                        type: 'button', className: 'ds-ha-target-link',
                        onClick: () => { setBulkTargetMode(true); setBulkSelected([]) },
                      }, '多选管理') : null),
                    ),
                  ),
                  targets.map(t => {
                    const optionLabel = targetOptionLabel(t)
                    const active = t.name === target
                    const bulkChecked = bulkSelected.includes(t.name)
                    return h('div', {
                      className: 'ds-ha-target-row' + (active ? ' is-active' : '') + (bulkTargetMode && bulkChecked ? ' is-bulk-selected' : ''),
                      key: t.name,
                    },
                      bulkTargetMode ? h('input', {
                        type: 'checkbox',
                        className: 'ds-ha-target-checkbox',
                        checked: bulkChecked,
                        'aria-label': '选择项目 ' + t.name,
                        onChange: () => toggleBulkTarget(t.name),
                      }) : null,
                      h('button', {
                        type: 'button',
                        className: 'ds-ha-target-choice',
                        role: 'option',
                        'aria-selected': active ? 'true' : 'false',
                        title: optionLabel,
                        onClick: () => (bulkTargetMode ? toggleBulkTarget(t.name) : selectTarget(t.name)),
                      }, optionLabel),
                      !bulkTargetMode && canDeleteTargets ? h('button', {
                        type: 'button',
                        className: 'ds-ha-target-delete',
                        title: '删除项目 ' + t.name,
                        'aria-label': '删除项目 ' + t.name,
                        onClick: (event) => {
                          event.stopPropagation()
                          openDeleteTargetDialog(t.name)
                        },
                      }, '×') : null,
                    )
                  }),
                ) : null,
              ) : null,
              h('button', { type: 'button', className: 'ds-ha-btn', onClick: manualRefresh, disabled: loading }, loading ? '刷新中…' : '立即刷新'),
              fetchedAt ? h('span', { className: 'ds-ha-refreshed' }, fetchedAt) : null,
            ),
          ),

          targetNotice ? h('div', { className: 'ds-ha-target-notice' }, targetNotice) : null,

          error ? h('div', { className: 'ds-ha-error' },
            h('div', { className: 'ds-ha-error-title' }, snap ? '刷新失败，正在显示上一次成功数据' : '无法读取 Armament 态势'),
            h('div', { className: 'ds-ha-error-detail' }, error + (health && health.dashboard_url ? '\n仪表盘地址：' + health.dashboard_url : '')),
          ) : null,

          loading && !snap
            ? h('div', { className: 'ds-ha-loading' }, '正在连接 Armament 仪表盘…')
            : (sessionId && !target && !error)
              ? (booted
                ? h('div', { className: 'ds-ha-panel ds-ha-unbound' },
                  h('div', { className: 'ds-ha-unbound-title' }, '当前对话还没有 Armament 项目'),
                  h('div', { className: 'ds-ha-unbound-desc' },
                    '这是一个新对话，不会继承其他对话的项目。直接发送测试任务，Router 会自动调用 armament_project_create 为本对话创建独立项目并绑定；也可以点“立即刷新”，或在右上角下拉选择已有项目绑定到本对话。',
                  ),
                )
                : h('div', { className: 'ds-ha-loading' }, '正在连接 Armament 仪表盘…'))
              : renderSnapshot(),

          (!loading && !snap && !error && !(sessionId && !target))
            ? h('div', { className: 'ds-ha-empty' }, targets.length ? '请选择一个目标项目' : '未发现 Armament 目标项目')
            : null,
        ),
        renderFindingModal(),
        renderEventModal(),
        renderUpdateModal(),
        renderDeleteTargetModal(),
        renderCampaignModal(),
        renderProxyDialog(),
        renderRubricEditor(),
        renderContinueModal(),
      )
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('conversation.view', () => ctx.slots.register({
          name: 'conversation.view',
          id: 'armament',
          order: 30,
          label: () => 'Armament',
        }, ArmamentView))
      },
    }
  },
})