'use strict';
'require baseclass';

return baseclass.extend({
    css: '\
    /* NYM VPN - Dark Theme */\
    :root {\
        --nym-green: #00ff94;\
        --nym-green-dim: rgba(0, 255, 148, 0.15);\
        --nym-green-glow: rgba(0, 255, 148, 0.4);\
        --bg-primary: #121218;\
        --bg-secondary: #1a1a24;\
        --bg-card: #1e1e2a;\
        --bg-card-hover: #252532;\
        --bg-input: #0d0d12;\
        --border-color: #2a2a3a;\
        --border-accent: #3a3a4a;\
        --text-primary: #e8e8ec;\
        --text-secondary: #9090a0;\
        --text-muted: #606070;\
        --danger: #ff4757;\
        --danger-dim: rgba(255, 71, 87, 0.15);\
        --warning: #ffa502;\
        --warning-dim: rgba(255, 165, 2, 0.15);\
        --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;\
        --font-mono: "SF Mono", "Fira Code", "JetBrains Mono", "Consolas", monospace;\
        /* Uppercase micro-labels share one tracking value for a calm rhythm. */\
        --label-spacing: 1.5px;\
    }\
    #view { background: var(--bg-primary) !important; min-height: 100vh; padding: 0 !important; }\
    .nym-container { background: var(--bg-primary); color: var(--text-primary); font-family: var(--font-sans); padding: 24px; max-width: 960px; margin: 0 auto; }\
    .nym-header { text-align: center; padding: 12px 0 28px; border-bottom: 1px solid var(--border-color); margin-bottom: 28px; }\
    .nym-logo { display: flex; justify-content: center; margin-bottom: 0; }\
    .nym-logo svg { height: 120px; width: auto; }\
    .nym-subtitle { color: var(--text-muted); font-size: 13px; margin-top: 12px; font-weight: 400; }\
    .nym-status-hero { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 16px; padding: 36px 24px; text-align: center; margin-bottom: 24px; position: relative; overflow: hidden; }\
    .nym-status-hero::before { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 1px; background: linear-gradient(90deg, transparent, var(--nym-green), transparent); opacity: 0; transition: opacity 0.5s; }\
    .nym-status-hero.connected::before { opacity: 1; }\
    .nym-status-ring { width: 160px; height: 160px; margin: 0 auto 32px; position: relative; }\
    .nym-status-ring-outer { width: 100%; height: 100%; border-radius: 50%; border: 2px solid var(--border-color); position: absolute; top: 0; left: 0; transition: all 0.5s ease; }\
    .nym-status-ring-inner { width: 140px; height: 140px; border-radius: 50%; background: var(--bg-secondary); position: absolute; top: 10px; left: 10px; display: flex; align-items: center; justify-content: center; flex-direction: column; transition: all 0.5s ease; }\
    .nym-status-ring-pulse { width: 100%; height: 100%; border-radius: 50%; position: absolute; top: 0; left: 0; border: 2px solid transparent; animation: none; }\
    .nym-status-hero.connected .nym-status-ring-outer { border-color: var(--nym-green); box-shadow: 0 0 30px var(--nym-green-glow), inset 0 0 20px var(--nym-green-dim); }\
    .nym-status-hero.connected .nym-status-ring-pulse { border-color: var(--nym-green); animation: pulse-ring 2s ease-out infinite; }\
    .nym-status-hero.connected .nym-status-ring-inner { background: var(--nym-green-dim); }\
    .nym-status-hero.connecting .nym-status-ring-outer, .nym-status-hero.disconnecting .nym-status-ring-outer { border-color: var(--warning); border-width: 3px; animation: rotate-ring 4s linear infinite; border-style: dashed; }\
    .nym-status-hero.connecting .nym-status-ring-inner, .nym-status-hero.disconnecting .nym-status-ring-inner { background: var(--warning-dim); }\
    .nym-status-hero.disconnected .nym-status-ring-outer { border-color: var(--text-muted); }\
    .nym-status-hero.offline .nym-status-ring-outer { border-color: var(--warning); border-style: dashed; }\
    .nym-status-hero.offline .nym-status-label { color: var(--warning); }\
    @keyframes pulse-ring { 0% { transform: scale(1); opacity: 1; } 100% { transform: scale(1.3); opacity: 0; } }\
    @keyframes rotate-ring { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }\
    .nym-status-label { font-size: 13px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-secondary); font-weight: 500; text-align: center; }\
    .nym-status-hero.connected .nym-status-label { color: var(--nym-green); }\
    .nym-status-hero.connecting .nym-status-label, .nym-status-hero.disconnecting .nym-status-label { color: var(--warning); }\
    .nym-uptime { font-family: var(--font-mono); font-size: 28px; font-weight: 300; color: var(--text-primary); margin-bottom: 8px; font-variant-numeric: tabular-nums; }\
    .nym-uptime-label { font-size: 11px; color: var(--text-muted); text-transform: uppercase; letter-spacing: var(--label-spacing); }\
    /* Connect / disconnect. Each side panel overlays its picker\
       (disconnected) and the live connection info (connected) in one grid\
       cell and dissolves between them. The picker also collapses, so once\
       connected the hero shrinks smoothly to the connection info and grows\
       back on disconnect. The collapse animates grid-template-rows 1fr -> 0fr,\
       which tracks the real height of the picker (a long list, an open legend),\
       unlike a max-height guess. The panels stretch to the row and the ring\
       column is pinned to its top (hero grid rules below), so the ring never\
       moves and the info, centred in its panel, glides rather than jumps.\
       visibility flips after the fade so the hidden layer is never clickable\
       and drops out of the tab order. */\
    .nym-panel-picker { grid-area: 1 / 1; align-self: start; min-width: 0; display: grid; grid-template-rows: 1fr; opacity: 1; visibility: visible; transition: grid-template-rows 0.5s ease-in-out, opacity 0.35s ease, visibility 0s linear; }\
    .nym-status-hero.connected .nym-panel-picker, .nym-status-hero.disconnecting .nym-panel-picker { grid-template-rows: 0fr; opacity: 0; visibility: hidden; transition: grid-template-rows 0.5s ease-in-out, opacity 0.35s ease, visibility 0s linear 0.5s; }\
    /* The clip box reaches 4px past the content, so focus rings on the\
       country and search fields are not cut off. */\
    .nym-panel-picker-body { min-height: 0; overflow: hidden; margin: -4px; padding: 4px; }\
    .nym-panel-info { grid-area: 1 / 1; align-self: center; min-width: 0; opacity: 0; visibility: hidden; text-align: center; transition: opacity 0.5s ease, visibility 0s linear 0.5s; }\
    .nym-status-hero.connected .nym-panel-info, .nym-status-hero.disconnecting .nym-panel-info { opacity: 1; visibility: visible; transition: opacity 0.5s ease, visibility 0s linear; }\
    .nym-gateway-label { font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); text-indent: 2px; color: var(--text-muted); margin-bottom: 8px; text-align: center; }\
    /* No transform here: a transformed ancestor disrupts the compositor-driven\
       flow animation on the chain line pseudo-element. */\
    /* The chain keeps its space under the ring in BOTH states (no max-height\
       collapse), so the ring never shifts — the chain only fades. min-height\
       covers first render, before buildConnectionChain has added content. */\
    .nym-connection-wrapper { display: flex; flex-direction: column; align-items: center; justify-content: center; padding-top: 20px; min-height: 44px; opacity: 0; visibility: hidden; transition: opacity 0.5s ease, visibility 0s linear 0.5s; pointer-events: none; }\
    .nym-status-hero.connected .nym-connection-wrapper, .nym-status-hero.disconnecting .nym-connection-wrapper { opacity: 1; visibility: visible; pointer-events: auto; transition: opacity 0.5s ease, visibility 0s linear; }\
    .nym-mode-label { font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--nym-green); opacity: 0.8; margin-bottom: 8px; }\
    /* Fast | Mixnet: the mode every device uses, above the gateways it\
       picks between. LuCI themes style bare buttons, hence !important. */\
    .nym-mode-switch { display: inline-flex; gap: 2px; padding: 3px; margin: -12px 0 24px; border: 1px solid var(--border-color); border-radius: 999px; background: var(--bg-input); }\
    .nym-mode-switch button { min-width: 96px; padding: 7px 18px !important; border: 0 !important; border-radius: 999px !important; background: transparent !important; color: var(--text-secondary) !important; font-size: 11px; text-transform: uppercase; letter-spacing: var(--label-spacing); cursor: pointer; box-shadow: none !important; transition: background 0.2s, color 0.2s; }\
    .nym-mode-switch button:hover { color: var(--text-primary) !important; }\
    .nym-mode-switch button.active { background: var(--nym-green-dim) !important; color: var(--nym-green) !important; }\
    .nym-connection-chain { display: flex; align-items: center; justify-content: center; padding-top: 0; gap: 0; margin: 0; }\
    .nym-chain-node { width: 14px; height: 14px; border-radius: 50%; background: var(--nym-green); opacity: 0.8; flex-shrink: 0; box-shadow: 0 0 6px var(--nym-green-glow); }\
    .nym-chain-line { width: 24px; height: 2px; opacity: 0.5; position: relative; overflow: hidden; }\
    /* Flow is animated via transform on a pseudo-element (compositor-only, no\
       per-frame main-thread repaint) instead of animating background-position. */\
    .nym-chain-line::after { content: ""; position: absolute; top: 0; left: 0; height: 100%; width: 200%; background: repeating-linear-gradient(90deg, var(--nym-green) 0px, var(--nym-green) 3px, transparent 3px, transparent 6px); animation: chain-flow 4s linear infinite; will-change: transform; }\
    .nym-chain-node.mixnet { width: 12px; height: 12px; opacity: 0.6; }\
    .nym-chain-line.long { width: 126px; }\
    @keyframes chain-flow { from { transform: translateX(0); } to { transform: translateX(-6px); } }\
    .nym-gateway-value { display: flex; flex-direction: column; align-items: center; gap: 4px; }\
    .nym-gateway-flag { font-size: 28px; line-height: 1; min-width: 36px; text-align: center; }\
    .nym-gateway-name { font-size: 12px; color: var(--text-primary); max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\
    .nym-gateway-id { font-size: 9px; color: var(--text-secondary); font-family: var(--font-mono); max-width: 100%; word-break: break-all; }\
    .nym-gateway-ip { font-size: 10px; color: var(--text-muted); font-family: monospace; }\
    .nym-gateway-empty { font-size: 24px; color: var(--text-muted); }\
    /* Operator family under the connected entry/exit; .same flags a shared family. */\
    .nym-gateway-family { font-size: 10px; color: var(--text-muted); max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\
    .nym-gateway-family.same { color: var(--warning); }\
    .nym-gateway-family-warn { font-size: 10px; color: var(--warning); text-transform: uppercase; letter-spacing: var(--label-spacing); }\
    .nym-action-buttons { display: flex; justify-content: center; gap: 16px; margin-top: 32px; }\
    .nym-action-buttons .nym-btn { flex: 1; max-width: 200px; text-align: center; }\
    /* The gateways of the mode the switch is not on, under the action\
       button: summary line, then the pickers for that pair behind Change. */\
    .nym-othergw { margin-top: 28px; padding-top: 18px; border-top: 1px solid var(--border-color); }\
    .nym-othergw-summary { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 6px 10px; }\
    .nym-othergw-label { font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-muted); margin-right: 4px; }\
    .nym-othergw-value { font-size: 13px; color: var(--text-primary); }\
    .nym-othergw-arrow { font-size: 12px; color: var(--text-muted); }\
    .nym-othergw-summary .nym-btn { margin-left: 8px; }\
    .nym-othergw-warning { max-width: 560px; margin: 12px auto 0; text-align: center; }\
    .nym-othergw-panel { margin-top: 16px; text-align: left; }\
    .nym-othergw-sides { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 20px; }\
    .nym-othergw-side { min-width: 0; background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: 12px; padding: 18px; }\
    .nym-othergw-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px; }\
    .nym-btn { padding: 14px 40px; font-size: 14px; font-weight: 600; letter-spacing: 0.3px; border: none; border-radius: 8px; cursor: pointer; transition: all 0.2s ease; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif; outline: none !important; box-shadow: none; }\
    .nym-btn:focus, .nym-btn:active { outline: none !important; box-shadow: none !important; }\
    .nym-btn:disabled { opacity: 0.4; cursor: not-allowed; }\
    .nym-btn-primary { background: var(--nym-green) !important; color: var(--bg-primary) !important; }\
    .nym-btn-primary:hover:not(:disabled) { background: #00e085 !important; box-shadow: 0 0 24px var(--nym-green-glow) !important; transform: translateY(-1px); }\
    .nym-btn-primary:focus:not(:disabled) { background: var(--nym-green) !important; box-shadow: none !important; }\
    .nym-btn-primary:active:not(:disabled) { transform: translateY(0); }\
    .nym-btn-danger { background: transparent !important; color: var(--danger) !important; border: 1px solid var(--danger) !important; }\
    .nym-btn-danger:hover:not(:disabled) { background: var(--danger-dim) !important; box-shadow: 0 0 24px var(--danger-dim) !important; transform: translateY(-1px); }\
    .nym-btn-danger:focus:not(:disabled) { background: transparent !important; box-shadow: none !important; }\
    .nym-btn-danger:active:not(:disabled) { background: var(--danger-dim) !important; transform: translateY(0); }\
    .nym-btn-secondary { background: transparent !important; color: var(--text-secondary) !important; border: 1px solid var(--border-color) !important; padding: 8px 16px; font-size: 12px; }\
    .nym-btn-secondary:hover:not(:disabled) { background: var(--bg-card-hover) !important; color: var(--text-primary) !important; border-color: var(--border-accent) !important; }\
    .nym-btn-small { padding: 8px 16px; font-size: 13px; }\
    .nym-card { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 12px; margin-bottom: 16px; overflow: hidden; }\
    .nym-card-header { padding: 16px 20px; display: flex; align-items: center; justify-content: space-between; cursor: pointer; transition: background 0.2s; user-select: none; }\
    .nym-card-header:hover { background: var(--bg-card-hover); }\
    .nym-card-title { display: flex; align-items: center; gap: 12px; font-size: 14px; font-weight: 500; color: var(--text-primary); }\
    .nym-card-icon { width: 32px; height: 32px; background: var(--nym-green-dim); border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 16px; color: var(--nym-green); }\
    .nym-card-icon svg { width: 16px; height: 16px; }\
    .nym-card-chevron { color: var(--text-muted); transition: transform 0.3s ease; font-size: 12px; }\
    .nym-card.expanded .nym-card-chevron { transform: rotate(180deg); }\
    .nym-card-body { padding: 0 20px 16px; display: none; }\
    .nym-card.expanded .nym-card-body { display: block; animation: slideDown 0.3s ease; }\
    @keyframes slideDown { from { opacity: 0; transform: translateY(-10px); } to { opacity: 1; transform: translateY(0); } }\
    .nym-modal-overlay { position: fixed; top: 0; left: 0; right: 0; bottom: 0; background: rgba(0, 0, 0, 0.85); display: flex; align-items: center; justify-content: center; z-index: 10000; backdrop-filter: blur(4px); animation: modalFadeIn 0.3s ease; }\
    .nym-modal-overlay.fade-out { animation: modalFadeOut 0.5s ease forwards; }\
    @keyframes modalFadeIn { from { opacity: 0; } to { opacity: 1; } }\
    @keyframes modalFadeOut { from { opacity: 1; } to { opacity: 0; } }\
    .nym-modal { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 16px; padding: 40px; text-align: center; max-width: 320px; width: 90%; }\
    .nym-modal-ring { width: 120px; height: 120px; margin: 0 auto 24px; position: relative; }\
    .nym-modal-ring-outer { width: 100%; height: 100%; border-radius: 50%; border: 3px dashed var(--warning); animation: rotate-ring 2s linear infinite; position: absolute; transition: all 0.3s ease; }\
    .nym-modal-ring-inner { width: 100px; height: 100px; border-radius: 50%; background: var(--warning-dim); position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); display: flex; align-items: center; justify-content: center; transition: all 0.3s ease; }\
    .nym-modal-overlay.success .nym-modal-ring-outer { border: 3px solid var(--nym-green); border-style: solid; animation: none; box-shadow: 0 0 30px var(--nym-green-glow); }\
    .nym-modal-overlay.success .nym-modal-ring-inner { background: var(--nym-green-dim); }\
    .nym-modal-overlay.success .nym-modal-icon { color: var(--nym-green); }\
    .nym-modal-icon { font-size: 32px; transition: color 0.3s ease; }\
    .nym-modal-ring-static { animation: none !important; border-style: solid !important; }\
    .nym-modal-title { color: var(--text-primary); font-size: 18px; font-weight: 600; margin-bottom: 8px; }\
    .nym-modal-message { color: var(--text-muted); font-size: 13px; line-height: 1.5; }\
    .nym-modal-buttons { display: flex; gap: 12px; justify-content: center; margin-top: 24px; }\
    .nym-modal-buttons .nym-btn { padding: 10px 24px; font-size: 14px; flex: 1; min-width: 100px; white-space: nowrap; text-align: center; }\
    .nym-modal-buttons .nym-btn-danger { background: transparent !important; background-color: transparent !important; background-image: none !important; color: var(--danger) !important; border: 1px solid var(--danger) !important; }\
    .nym-modal-buttons .nym-btn-danger:hover { background: var(--danger-dim) !important; background-color: var(--danger-dim) !important; box-shadow: 0 0 24px var(--danger-dim) !important; }\
    .nym-modal-buttons .nym-btn-primary { background: var(--nym-green) !important; background-color: var(--nym-green) !important; background-image: none !important; color: var(--bg-primary) !important; }\
    .nym-modal-buttons .nym-btn-primary:hover { background: #00e085 !important; background-color: #00e085 !important; box-shadow: 0 0 24px var(--nym-green-glow) !important; }\
    .nym-toast-container { position: fixed; top: 20px; right: 20px; z-index: 10001; display: flex; flex-direction: column; gap: 10px; max-width: 360px; }\
    .nym-toast { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 10px; padding: 14px 18px; display: flex; align-items: center; gap: 12px; animation: slideIn 0.3s ease; box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4); }\
    .nym-toast.success { border-left: 3px solid var(--nym-green); }\
    .nym-toast.error { border-left: 3px solid var(--danger); }\
    .nym-toast.warning { border-left: 3px solid var(--warning); }\
    .nym-toast-icon { font-size: 18px; flex-shrink: 0; }\
    .nym-toast.success .nym-toast-icon { color: var(--nym-green); }\
    .nym-toast.error .nym-toast-icon { color: var(--danger); }\
    .nym-toast.warning .nym-toast-icon { color: var(--warning); }\
    .nym-toast-message { color: var(--text-primary); font-size: 13px; flex: 1; }\
    .nym-toast-close { background: none; border: none; color: var(--text-muted); cursor: pointer; padding: 4px; font-size: 16px; }\
    .nym-toast-close:hover { color: var(--text-primary); }\
    @keyframes slideIn { from { opacity: 0; transform: translateX(100px); } to { opacity: 1; transform: translateX(0); } }\
    @keyframes slideOut { from { opacity: 1; transform: translateX(0); } to { opacity: 0; transform: translateX(100px); } }\
    /* Account-card state text (service down, stale account): live state, not\
       a lead sentence — the cards no longer carry leads. */\
    .nym-state-note { color: var(--text-muted); font-size: 13px; margin-bottom: 20px; line-height: 1.6; }\
    /* Progressive disclosure: an (i) button after a row or group title that\
       unfolds the full explanation under the one-clause description. */\
    .nym-info-btn { display: inline-flex; align-items: center; justify-content: center; width: 20px; height: 20px; padding: 0; margin: 0; border: none; border-radius: 50%; background: transparent; color: var(--text-muted); cursor: pointer; flex-shrink: 0; transition: color 0.15s, background 0.15s, box-shadow 0.15s; }\
    .nym-info-btn svg { display: block; }\
    .nym-info-btn:hover { color: var(--text-primary); background: var(--bg-card-hover); }\
    .nym-info-btn:focus { outline: none; }\
    .nym-info-btn:focus-visible { box-shadow: 0 0 0 3px var(--nym-green-dim); color: var(--nym-green); }\
    .nym-info-btn.open { color: var(--nym-green); }\
    .nym-more { margin: 10px 0 2px; padding: 8px 0 8px 12px; border-left: 2px solid var(--nym-green-dim); animation: moreIn 0.18s ease both; }\
    .nym-more[hidden] { display: none; }\
    @keyframes moreIn { from { opacity: 0; transform: translateY(-3px); } to { opacity: 1; transform: none; } }\
    .nym-more-text { font-size: 12.5px; line-height: 1.6; color: var(--text-secondary); }\
    .nym-more-text code { font-family: var(--font-mono); font-size: 11px; color: var(--text-primary); }\
    .nym-learn-more { display: inline-block; margin-top: 6px; font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--nym-green); text-decoration: none; opacity: 0.85; }\
    .nym-learn-more:hover { opacity: 1; text-decoration: underline; }\
    .nym-group-title .nym-info-btn { margin-left: -2px; }\
    .nym-form-group { margin-bottom: 20px; }\
    .nym-form-label { display: block; font-size: 11px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-secondary); margin-bottom: 8px; }\
    .nym-select, .nym-input { box-sizing: border-box; }\
    .nym-select { width: 100%; padding: 12px 16px; background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 14px; font-family: inherit; cursor: pointer; appearance: none; background-image: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' width=\'12\' height=\'12\' viewBox=\'0 0 12 12\'%3E%3Cpath fill=\'%23606070\' d=\'M6 8L1 3h10z\'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: right 16px center; transition: border-color 0.2s, box-shadow 0.2s; }\
    .nym-select:hover { border-color: var(--border-accent); }\
    .nym-select:focus { outline: none; border-color: var(--nym-green); box-shadow: 0 0 0 3px var(--nym-green-dim); }\
    .nym-input { width: 100%; padding: 12px 16px; background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 14px; font-family: inherit; transition: border-color 0.2s, box-shadow 0.2s; }\
    .nym-input::placeholder { color: var(--text-muted); }\
    .nym-input:focus { outline: none; border-color: var(--nym-green); box-shadow: 0 0 0 3px var(--nym-green-dim); }\
    .nym-toggle-row { display: flex; align-items: center; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid var(--border-color); }\
    .nym-toggle-row:last-child { border-bottom: none; }\
    .nym-toggle-info { flex: 1; }\
    .nym-toggle-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 2px; }\
    .nym-toggle-title { font-size: 14px; color: var(--text-primary); }\
    /* Row marker for switches that apply on the next connect; explained once\
       in the card lead so no row has to spell it out. */\
    .nym-toggle-tag { font-size: 9px; line-height: 1; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-muted); border: 1px solid var(--border-accent); border-radius: 4px; padding: 3px 5px 2px; white-space: nowrap; }\
    .nym-toggle-desc { font-size: 13px; color: var(--text-muted); line-height: 1.5; }\
    .nym-toggle-warning, .nym-toggle-status { font-size: 11px; margin-top: 6px; line-height: 1.4; }\
    .nym-toggle-warning { color: var(--warning); }\
    .nym-toggle-status { color: var(--text-muted); }\
    .nym-toggle-status.active { color: var(--nym-green); }\
    /* Groups: a muted micro-label over a run of rows. The first group in a\
       card body sits flush; later ones get a rule and breathing room. */\
    .nym-group { padding-top: 4px; margin-top: 14px; }\
    .nym-card-body > .nym-group:first-child, .nym-subpanel > .nym-group, .nym-split-section > .nym-group { margin-top: 0; }\
    .nym-group-head { padding: 0 0 4px; }\
    .nym-group-titlebar { display: flex; align-items: center; gap: 12px; }\
    .nym-group-titlebar > .nym-group-title { flex: 1 1 auto; min-width: 0; }\
    .nym-group-title { font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--nym-green); opacity: 0.85; font-weight: 500; display: flex; align-items: center; gap: 8px; }\
    .nym-group-title::after { content: ""; flex: 1; height: 1px; background: var(--border-color); }\
    .nym-group-desc { font-size: 12px; color: var(--text-muted); line-height: 1.5; margin-top: 8px; }\
    /* A row with a block that belongs to it (the kill-switch and its inbound\
       exceptions): the row loses its own rule, the pair shares one, and a\
       hairline on the left ties the block to the row. */\
    .nym-row-with-sub { border-bottom: 1px solid var(--border-color); }\
    .nym-row-with-sub:last-child { border-bottom: none; }\
    .nym-row-with-sub > .nym-toggle-row { border-bottom: none; }\
    .nym-subpanel { margin: 0 0 10px 12px; padding: 2px 0 2px 16px; border-left: 2px solid var(--nym-green-dim); }\
    /* On-demand add forms: a quiet text button in the group head opens the\
       form; the form is in the DOM from the start (ids, Enter-to-add and\
       the harness are unchanged), just hidden until asked for. */\
    .nym-add-open { flex-shrink: 0; padding: 2px 8px; border: 1px solid var(--border-color); border-radius: 4px; background: transparent; color: var(--text-secondary); font-family: inherit; font-size: 11px; line-height: 1.4; letter-spacing: 0.2px; cursor: pointer; transition: color 0.15s, border-color 0.15s; }\
    .nym-add-open:hover, .nym-add-open:focus-visible { color: var(--nym-green); border-color: var(--nym-green); outline: none; }\
    .nym-exemption-add[hidden] { display: none; }\
    /* Advisory lines: a plain sentence in the warning colour, no box. */\
    .nym-note { font-size: 12px; line-height: 1.5; color: var(--text-muted); margin-bottom: 16px; }\
    .nym-note-warn { color: var(--warning); }\
    .nym-note code { font-family: var(--font-mono); font-size: 11px; }\
    .nym-toggle { position: relative; width: 48px; height: 26px; flex-shrink: 0; margin-left: 16px; }\
    .nym-toggle input { opacity: 0; width: 0; height: 0; }\
    .nym-toggle-slider { position: absolute; cursor: pointer; top: 0; left: 0; right: 0; bottom: 0; background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 26px; transition: all 0.3s ease; }\
    .nym-toggle-slider::before { position: absolute; content: ""; height: 18px; width: 18px; left: 3px; bottom: 3px; background: var(--text-muted); border-radius: 50%; transition: all 0.3s ease; }\
    .nym-toggle input:checked + .nym-toggle-slider { background: var(--nym-green-dim); border-color: var(--nym-green); }\
    .nym-toggle input:checked + .nym-toggle-slider::before { transform: translateX(22px); background: var(--nym-green); }\
    .nym-tuning-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin: 12px 0; }\
    .nym-tuning-num { width: 100%; height: 44px; padding-top: 0; padding-bottom: 0; }\
    .nym-gateway-section { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }\
    @media (max-width: 600px) { .nym-gateway-section { grid-template-columns: 1fr; } }\
    .nym-gateway-box { background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: 8px; padding: 16px; }\
    .nym-gateway-box-title { font-size: 11px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--nym-green); margin-bottom: 12px; display: flex; align-items: center; gap: 8px; }\
    .nym-gateway-box-title::before { content: ""; width: 6px; height: 6px; background: var(--nym-green); border-radius: 50%; }\
    .nym-gateway-loading { color: var(--text-muted); font-size: 13px; font-style: italic; padding: 12px 0; }\
    /* Gateway row: two lines on a two-column grid. Line 1 is the name\
       (minmax(0, 1fr): it may shrink; one line, ellipsised, full text in its\
       title) and the tier; line 2 the telemetry and, on a .tagged row, the\
       No CT marker. The right column is sized by its content, so the marker\
       can never be squeezed. Every row is the same two lines high, so\
       the list shows as many as fit. */\
    .nym-gateway-option { position: relative; display: grid; grid-template-columns: minmax(0, 1fr) auto; column-gap: 10px; row-gap: 2px; align-items: center; padding: 7px 10px; background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 6px; margin-bottom: 4px; cursor: pointer; transition: border-color 0.2s, background 0.2s, box-shadow 0.2s; animation: rowIn 0.22s ease both; animation-delay: calc(var(--i, 0) * 28ms); }\
    .nym-gateway-option[hidden] { display: none; }\
    @keyframes rowIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }\
    .nym-gateway-option:hover { border-color: var(--border-accent); background: var(--bg-card-hover); }\
    .nym-gateway-option.selected, .nym-gateway-option.selected:hover { border-color: var(--nym-green); background: var(--nym-green-dim); box-shadow: inset 3px 0 0 var(--nym-green); }\
    .nym-gateway-option.selected .nym-gateway-option-name { color: var(--nym-green); }\
    /* The radio stays in the tree (keyboard focus, form semantics) but off\
       the canvas; the row shows focus for it. */\
    .nym-gateway-option input[type="radio"] { position: absolute; opacity: 0; width: 1px; height: 1px; margin: 0; pointer-events: none; }\
    .nym-gateway-option:focus-within { border-color: var(--nym-green); box-shadow: 0 0 0 3px var(--nym-green-dim); }\
    .nym-gateway-option.selected:focus-within { box-shadow: inset 3px 0 0 var(--nym-green), 0 0 0 3px var(--nym-green-dim); }\
    .nym-gateway-option-name { grid-column: 1; grid-row: 1; min-width: 0; font-size: 13px; line-height: 1.35; color: var(--text-primary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; transition: color 0.2s; }\
    .nym-gateway-option-flag { margin-right: 6px; }\
    /* Telemetry line: mono, lower-case tokens separated by middle dots, one\
       line that ellipsises (full text in its title). It spans the row unless\
       markers share the line. */\
    .nym-gateway-option-meta { grid-column: 1 / -1; grid-row: 2; min-width: 0; min-height: 1.4em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-family: var(--font-mono); font-size: 10px; line-height: 1.4; letter-spacing: 0.2px; color: var(--text-muted); }\
    .nym-gateway-option.tagged .nym-gateway-option-meta { grid-column: 1; }\
    .nym-gateway-option-meta > span + span::before { content: "\\00b7"; margin: 0 6px; color: var(--border-accent); }\
    .nym-gateway-option-family { color: var(--text-secondary); }\
    .nym-gateway-option-note { font-style: italic; }\
    .nym-gateway-option-tags { grid-column: 2; grid-row: 2; justify-self: end; display: flex; gap: 4px; }\
    /* Tier: tracked micro-label with a state dot, same family as the\
       Inbound Services status. Colour lives in the dot; the word stays\
       readable without it. */\
    .nym-gateway-tier { grid-column: 2; grid-row: 1; justify-self: end; display: inline-flex; align-items: center; gap: 6px; font-size: 9px; line-height: 1; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-secondary); white-space: nowrap; }\
    .nym-gateway-tier::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--text-muted); flex-shrink: 0; }\
    .nym-gateway-tier.high::before { background: var(--nym-green); box-shadow: 0 0 6px var(--nym-green-glow); }\
    .nym-gateway-tier.medium::before { background: var(--warning); }\
    .nym-gateway-tier.low::before { background: var(--danger); }\
    .nym-gateway-tier.offline, .nym-gateway-tier.unknown { color: var(--text-muted); }\
    /* No CT: an outlined tag like the reconnect tag, in the warning colour —\
       "not applicable while Circumvention Transports is on", not an error.\
       Sized to the telemetry line, so a tagged row is no taller. */\
    .nym-gateway-ct-tag { flex-shrink: 0; font-size: 9px; line-height: 1; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--warning); border: 1px solid var(--warning); border-radius: 4px; padding: 2px 4px 1px; white-space: nowrap; opacity: 0.9; }\
    .nym-gateway-list-footer { display: flex; align-items: center; gap: 6px; font-size: 11px; color: var(--text-muted); margin-top: 8px; }\
    .nym-gateway-nomatch { color: var(--text-muted); font-size: 12px; font-style: italic; padding: 10px 0; text-align: center; }\
    /* CT-incompatible: the text dims, the tier and the marker keep full\
       contrast so the reason is the most legible thing on the row. */\
    .nym-gateway-option.disabled { cursor: not-allowed; border-style: dashed; }\
    .nym-gateway-option.disabled:hover { border-color: var(--border-color); background: var(--bg-input); }\
    .nym-gateway-option.disabled .nym-gateway-option-name, .nym-gateway-option.disabled .nym-gateway-option-meta { opacity: 0.45; }\
    .nym-gateway-option.disabled .nym-gateway-tier::before { background: var(--text-muted); box-shadow: none; }\
    .nym-gateway-search { height: 36px; padding: 0 12px 0 32px; font-size: 12px; background-image: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' width=\'14\' height=\'14\' viewBox=\'0 0 16 16\'%3E%3Ccircle cx=\'7\' cy=\'7\' r=\'4.8\' fill=\'none\' stroke=\'%23606070\' stroke-width=\'1.6\'/%3E%3Cpath d=\'M10.6 10.6L14 14\' stroke=\'%23606070\' stroke-width=\'1.6\' stroke-linecap=\'round\'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: 11px center; }\
    .nym-gateway-list { max-height: 290px; overflow-y: auto; }\
    .nym-gateway-list::-webkit-scrollbar { width: 4px; }\
    .nym-gateway-list::-webkit-scrollbar-track { background: var(--bg-input); }\
    .nym-gateway-list::-webkit-scrollbar-thumb { background: var(--border-accent); border-radius: 2px; }\
    .nym-info-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; }\
    @media (max-width: 500px) { .nym-info-grid { grid-template-columns: 1fr; } }\
    .nym-info-item { background: var(--bg-secondary); padding: 12px 16px; border-radius: 8px; border: 1px solid var(--border-color); }\
    .nym-info-label { font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-muted); margin-bottom: 4px; }\
    .nym-info-value { font-size: 14px; color: var(--text-primary); word-break: break-all; }\
    .nym-info-value.truncate { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\
    .nym-account-logged-in { text-align: center; padding: 20px 0; }\
    .nym-account-id { background: var(--bg-input); padding: 12px 16px; border-radius: 8px; font-size: 12px; font-family: var(--font-mono); color: var(--text-secondary); word-break: break-all; margin-bottom: 16px; border: 1px solid var(--border-color); }\
    .nym-account-state { display: inline-block; padding: 6px 14px; background: var(--nym-green-dim); color: var(--nym-green); border-radius: 20px; font-size: 12px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif; font-weight: 500; letter-spacing: 0.3px; margin-bottom: 20px; }\
    /* Card meta: header status badge + framed info panel + footer action bar.\
       Used by Account (passport) and Service (daemon) cards. */\
    .nym-card-header-meta { display: flex; align-items: center; gap: 16px; }\
    .nym-card-status { display: inline-flex; align-items: center; gap: 10px; font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--nym-green); font-weight: 500; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; padding-left: 4px; min-width: 0; flex-shrink: 0; }\
    .nym-card-status.stopped { color: var(--danger); }\
    .nym-card-status-text { max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\
    .nym-card-status-indicator { position: relative; width: 8px; height: 8px; flex-shrink: 0; }\
    .nym-card-status-indicator::before { content: ""; position: absolute; inset: 0; border-radius: 50%; background: var(--nym-green); box-shadow: 0 0 8px var(--nym-green-glow); }\
    .nym-card-status-indicator::after { display: none; }\
    .nym-card-status.stopped .nym-card-status-indicator::before { background: var(--danger); box-shadow: 0 0 8px rgba(255, 71, 87, 0.4); }\
    .nym-card-status.stopped .nym-card-status-indicator::after { border-color: var(--danger); animation: none; opacity: 0.5; }\
    .nym-account-panel { padding: 4px 0 0; }\
    .nym-info-frame { position: relative; background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: 10px; padding: 18px 22px; overflow: hidden; }\
    .nym-info-frame::before { display: none; }\
    .nym-info-frame-main { display: flex; align-items: center; justify-content: space-between; gap: 20px; flex-wrap: wrap; }\
    .nym-info-frame-id-row { display: inline-flex; align-items: center; gap: 12px; min-width: 0; }\
    .nym-info-frame-id-row .nym-info-frame-value { min-width: 0; }\
    .nym-info-frame-main > .nym-info-frame-value { min-width: 0; }\
    .nym-info-frame.stopped { background: var(--danger-dim); }\
    .nym-info-frame.stopped::before { display: none; }\
    .nym-info-frame-label { font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--nym-green); opacity: 0.85; margin-bottom: 10px; font-weight: 500; font-family: var(--font-sans); display: flex; align-items: center; gap: 8px; }\
    .nym-info-frame-label::after { display: none; }\
    .nym-info-frame.stopped .nym-info-frame-label { color: var(--danger); }\
    .nym-info-frame-value { font-family: "SF Mono", "Fira Code", "JetBrains Mono", "Consolas", monospace; font-size: 13px; line-height: 1.75; color: var(--text-primary); word-break: break-all; letter-spacing: 0.5px; user-select: all; }\
    .nym-identity-copy { width: 32px; height: 32px; flex-shrink: 0; display: inline-flex; align-items: center; justify-content: center; background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-muted); cursor: pointer; padding: 0; transition: all 0.15s ease; }\
    .nym-identity-copy:hover { color: var(--nym-green); border-color: var(--nym-green); background: var(--nym-green-dim); box-shadow: 0 0 16px var(--nym-green-dim); }\
    .nym-identity-copy:active { transform: scale(0.96); }\
    .nym-identity-copy svg { width: 14px; height: 14px; display: block; }\
    .nym-identity-copy.copied { color: var(--nym-green); border-color: var(--nym-green); background: var(--nym-green-dim); }\
    .nym-card-actions-bar { display: flex; align-items: stretch; margin: 20px -20px -20px; border-top: 1px solid var(--border-color); }\
    .nym-card-action { flex: 1; display: inline-flex; align-items: center; justify-content: center; gap: 10px; padding: 14px 12px; background: transparent; border: none; color: var(--text-secondary); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-size: 13px; font-weight: 500; letter-spacing: 0.4px; cursor: pointer; transition: color 0.15s ease, background 0.15s ease; border-radius: 0; outline: none; }\
    .nym-card-action:first-child { border-bottom-left-radius: 12px; }\
    .nym-card-action:last-child { border-bottom-right-radius: 12px; }\
    .nym-card-action:hover:not(:disabled) { color: var(--text-primary); background: var(--bg-card-hover); }\
    .nym-card-action:focus, .nym-card-action:active { outline: none; box-shadow: none; }\
    .nym-card-action:disabled { color: var(--text-muted); opacity: 0.4; cursor: not-allowed; }\
    .nym-card-action svg { width: 14px; height: 14px; display: block; transition: transform 0.4s ease; }\
    .nym-card-action.success:hover:not(:disabled) { color: var(--nym-green); background: var(--nym-green-dim); }\
    .nym-card-action.danger:hover:not(:disabled) { color: var(--danger); background: var(--danger-dim); }\
    .nym-card-action.rotate:hover:not(:disabled) svg { transform: rotate(-180deg); }\
    .nym-card-action-divider { width: 1px; background: var(--border-color); margin: 10px 0; }\
    .nym-footer { text-align: center; padding: 24px 0; border-top: 1px solid var(--border-color); margin-top: 24px; }\
    .nym-footer-info { display: flex; justify-content: center; gap: 32px; font-size: 12px; color: var(--text-muted); }\
    .nym-footer-item span { color: var(--text-secondary); }\
    .nym-tooltip { position: relative; display: inline-flex; align-items: center; justify-content: center; width: 16px; height: 16px; background: var(--border-color); border-radius: 50%; font-size: 10px; color: var(--text-muted); cursor: help; margin-left: 8px; }\
    .nym-tooltip::after { content: attr(data-tip); position: absolute; bottom: 100%; left: 50%; transform: translateX(-50%); padding: 8px 12px; background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: 6px; font-size: 11px; color: var(--text-secondary); white-space: nowrap; opacity: 0; visibility: hidden; transition: all 0.2s; z-index: 100; margin-bottom: 8px; }\
    .nym-tooltip:hover::after { opacity: 1; visibility: visible; }\
    /* Always-on check interval: a full-width row under the switch. */\
    .nym-divider { height: 1px; background: var(--border-color); margin: 20px 0; }\
    .nym-exemption-table { display: grid; gap: 6px; }\
    .nym-exemption-header { display: grid; grid-template-columns: 64px 64px 1fr 100px 28px; gap: 12px; padding: 0 12px; font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-muted); margin-bottom: 4px; }\
    .nym-exemption-row { display: grid; grid-template-columns: 64px 64px 1fr 100px 28px; gap: 12px; align-items: center; padding: 10px 12px; background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 6px; transition: opacity 0.2s; }\
    .nym-exemption-row.pending { opacity: 0.6; }\
    .nym-exemption-row.removing { opacity: 0; }\
    .nym-exemption-proto { font-size: 12px; color: var(--text-primary); font-weight: 500; }\
    .nym-exemption-port { font-size: 13px; color: var(--text-primary); }\
    .nym-exemption-label { font-size: 12px; color: var(--text-secondary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\
    .nym-exemption-status { font-size: 11px; color: var(--text-muted); display: flex; align-items: center; gap: 6px; }\
    .nym-exemption-status::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--nym-green); }\
    .nym-exemption-status.inert { color: var(--text-muted); }\
    .nym-exemption-status.inert::before { background: var(--text-muted); }\
    .nym-exemption-delete { width: 24px; height: 24px; display: flex; align-items: center; justify-content: center; cursor: pointer; color: var(--text-muted); font-size: 18px; border-radius: 4px; transition: all 0.2s; user-select: none; }\
    .nym-exemption-delete:hover { color: var(--danger); background: var(--danger-dim); }\
    .nym-exemption-empty { font-size: 13px; color: var(--text-muted); font-style: italic; padding: 22px 12px; text-align: center; border: 1px dashed var(--border-accent); border-radius: 10px; }\
    /* Split-tunnel exclusions — wider value column for device names/domains, with\
       an inline enable toggle and delete per row. */\
    .nym-split-header, .nym-split-row { display: grid; grid-template-columns: 76px minmax(0,1.4fr) 124px minmax(0,1fr) 52px 28px; gap: 12px; align-items: center; }\
    .nym-split-header { padding: 0 12px; font-size: 10px; text-transform: uppercase; letter-spacing: var(--label-spacing); color: var(--text-muted); margin-bottom: 4px; }\
    .nym-split-row { padding: 10px 12px; background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 6px; transition: opacity 0.2s; }\
    .nym-split-row.inert { opacity: 0.55; }\
    .nym-split-row.removing { opacity: 0; }\
    .nym-split-section .nym-exemption-addrow { grid-template-columns: minmax(0,1fr) 132px 150px auto; }\
    .nym-split-row .nym-split-via { height: 32px; line-height: 32px; padding: 0 26px 0 10px; font-size: 12px; background-position: right 10px center; }\
    .nym-toggle-sm { width: 40px; height: 22px; margin-left: 0; }\
    .nym-toggle-sm .nym-toggle-slider::before { height: 15px; width: 15px; bottom: 2px; }\
    .nym-toggle-sm input:checked + .nym-toggle-slider::before { transform: translateX(18px); }\
    /* Custom DNS server list — one row per server, added/removed individually. */\
    .nym-dns-list { display: grid; gap: 6px; margin-bottom: 16px; }\
    .nym-dns-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 14px; background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 6px; transition: opacity 0.2s; }\
    .nym-dns-row.removing { opacity: 0; }\
    .nym-dns-ip { font-family: var(--font-mono); font-size: 13px; color: var(--text-primary); word-break: break-all; }\
    /* Low-key advisory line — a muted sentence, not a full bordered/glowing\
       alert strip. */\
    .nym-inline-note { font-size: 13px; line-height: 1.5; color: var(--text-muted); margin-bottom: 16px; }\
    /* Grouped Add-Exemption panel: a subtle inset card so the input row reads\
       as one deliberate form area instead of loose controls on the page. */\
    .nym-exemption-add, .nym-form-panel { margin-top: 12px; padding: 14px; background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: 10px; }\
    .nym-exemption-add .nym-form-label, .nym-form-panel .nym-form-label { margin-bottom: 12px; }\
    .nym-exemption-addrow { display: grid; grid-template-columns: 96px 120px 1fr auto; gap: 10px; align-items: center; }\
    .nym-exemption-addrow .nym-select { height: 44px; line-height: 44px; padding: 0 28px 0 16px; text-align: center; text-align-last: center; background-position: right 12px center; }\
    .nym-exemption-addrow .nym-input { height: 44px; padding-top: 0; padding-bottom: 0; }\
    .nym-exemption-addrow .nym-btn { height: 40px; padding: 0 18px; font-size: 13px; }\
    /* Shared input + Save row (DNS servers, etc.) — same 44px control sizing as\
       the exemption add-row so every form action reads identically. */\
    .nym-form-row { display: flex; gap: 10px; align-items: center; }\
    .nym-form-row .nym-input { flex: 1; height: 44px; padding-top: 0; padding-bottom: 0; }\
    .nym-form-row .nym-btn { height: 40px; padding: 0 18px; font-size: 13px; flex-shrink: 0; }\
    /* Card-level form action (Apply in Mixnet Tuning): right-aligned and\
       small, so only the Connect button in the hero reads as the main action. */\
    .nym-card-actions { display: flex; justify-content: flex-end; margin-top: 16px; }\
    .nym-btn-spinner { display: inline-block; width: 12px; height: 12px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; vertical-align: -2px; margin-right: 6px; animation: rotate-ring 0.8s linear infinite; }\
    @media (max-width: 600px) {\
        .nym-exemption-header { display: none; }\
        .nym-exemption-row { grid-template-columns: auto auto 1fr auto; gap: 4px 12px; }\
        .nym-exemption-row > .nym-exemption-proto { grid-column: 1; grid-row: 1; }\
        .nym-exemption-row > .nym-exemption-port { grid-column: 2; grid-row: 1; }\
        .nym-exemption-row > .nym-exemption-status { grid-column: 3; grid-row: 1; justify-self: end; }\
        .nym-exemption-row > .nym-exemption-delete { grid-column: 4; grid-row: 1; }\
        .nym-exemption-row > .nym-exemption-label { grid-column: 1 / -1; grid-row: 2; font-size: 11px; }\
        .nym-subpanel { margin-left: 4px; padding-left: 12px; }\
        .nym-exemption-addrow { grid-template-columns: 96px 1fr; }\
        .nym-exemption-addrow > input[type="text"]:nth-of-type(2) { grid-column: 1 / -1; }\
        .nym-exemption-addrow > button { grid-column: 1 / -1; }\
        .nym-split-header { display: none; }\
        .nym-split-row { grid-template-columns: 1fr auto auto auto; }\
        .nym-split-row > .nym-exemption-proto { grid-row: 1; grid-column: 1; }\
        .nym-split-row > div:nth-of-type(2) { grid-row: 2; grid-column: 1 / -1; }\
        .nym-split-row > div:nth-of-type(3) { grid-row: 3; grid-column: 1 / -1; font-size: 11px; }\
        .nym-split-row > .nym-split-via { grid-row: 1; grid-column: 2; width: auto; }\
        .nym-split-row > .nym-toggle-sm { grid-row: 1; grid-column: 3; justify-self: end; }\
        .nym-split-row > .nym-exemption-delete { grid-row: 1; grid-column: 4; justify-self: end; }\
        .nym-split-section .nym-exemption-addrow { grid-template-columns: 1fr auto; }\
        .nym-split-section .nym-exemption-addrow > input.nym-input { grid-column: 1 / -1; }\
    }\
    .nym-text-center { text-align: center; }\
    .nym-text-muted { color: var(--text-muted); }\
    .nym-mt-16 { margin-top: 16px; }\
    .nym-mb-16 { margin-bottom: 16px; }\
    .cbi-map > h2, .cbi-map > .cbi-map-descr { display: none !important; }\
    .cbi-page-actions { display: none !important; }\
    .nym-container button.nym-btn, .nym-container button.nym-btn:hover, .nym-container button.nym-btn:focus, .nym-container button.nym-btn:active { background-image: none !important; box-shadow: none !important; outline: none !important; text-shadow: none !important; }\
    .nym-container button.nym-btn-danger, .nym-container button.nym-btn-danger:hover, .nym-container button.nym-btn-danger:focus, .nym-container button.nym-btn-danger:active { background: transparent !important; background-color: transparent !important; background-image: none !important; color: var(--danger) !important; border-color: var(--danger) !important; }\
    .nym-container button.nym-btn-danger:hover { background: var(--danger-dim) !important; background-color: var(--danger-dim) !important; }\
    /* Hero grid: the pickers get most of the width, the ring column only what\
       the 160px ring, the uptime and the hop chain need (200px). Named areas\
       let the same three children re-flow: ring above the two panels on a\
       mid-width screen, one column on a phone. The panels stretch to the\
       row, so entry and exit are always the same height and their connected\
       info sits level, centred beside the ring; the ring column stays at the\
       top, so the ring holds still while the row resizes. */\
    .nym-hero-gateway-row { display: grid; grid-template-columns: minmax(0, 1fr) 200px minmax(0, 1fr); grid-template-areas: "entry center exit"; column-gap: 20px; row-gap: 20px; align-items: stretch; margin-bottom: 24px; }\
    .nym-hero-gateway-row > .nym-hero-gateway-panel:first-child { grid-area: entry; }\
    .nym-hero-gateway-row > .nym-hero-gateway-panel:last-child { grid-area: exit; }\
    /* Connected: the panel sheds its card chrome; what is left is the\
       connection info, centred beside the ring. */\
    .nym-status-hero.connected .nym-hero-gateway-panel, .nym-status-hero.disconnecting .nym-hero-gateway-panel { background: transparent; border-color: transparent; text-align: center; }\
    /* display:grid stacks .nym-panel-picker and .nym-panel-info in the same\
       cell (grid-area 1/1) for the swap — see the connect / disconnect rules. */\
    .nym-hero-gateway-panel { min-width: 0; display: grid; background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: 12px; padding: 18px; transition: background 0.4s ease, border-color 0.3s ease; text-align: left; }\
    .nym-hero-gateway-panel:hover { border-color: var(--border-accent); }\
    .nym-hero-gateway-panel .nym-gateway-box-title, .nym-othergw-side .nym-gateway-box-title { margin-bottom: 14px; font-size: 11px; }\
    .nym-hero-gateway-panel .nym-select, .nym-othergw-side .nym-select { font-size: 13px; padding: 0 16px; height: 44px; line-height: 44px; background-position: right 14px center; text-align: center; text-align-last: center; }\
    .nym-hero-gateway-panel .nym-gateway-list, .nym-othergw-side .nym-gateway-list { margin-top: 10px; }\
    .nym-hero-gateway-panel .nym-gateway-option-name, .nym-othergw-side .nym-gateway-option-name { font-size: 12px; }\
    .nym-hero-gateway-panel .nym-gateway-loading, .nym-othergw-side .nym-gateway-loading { font-size: 12px; padding: 10px 0; text-align: center; }\
    .nym-hero-gateway-panel .nym-form-label, .nym-othergw-side .nym-form-label { font-size: 10px; text-align: center; margin-top: 8px; margin-bottom: 10px; }\
    .nym-hero-center { grid-area: center; align-self: start; min-width: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 0; }\
    .nym-hero-center .nym-status-ring { margin-bottom: 24px; }\
    .nym-hero-center .nym-uptime { margin-top: 8px; }\
    /* Mid width: the ring alone on top, the two pickers side by side under it,\
       so each keeps a usable width down to the phone breakpoint. */\
    @media (max-width: 960px) {\
        .nym-hero-gateway-row { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); grid-template-areas: "center center" "entry exit"; }\
    }\
    @media (max-width: 700px) {\
        .nym-hero-gateway-row { grid-template-columns: minmax(0, 1fr); grid-template-areas: "center" "entry" "exit"; row-gap: 16px; }\
        .nym-hero-gateway-panel { width: 100%; max-width: 420px; justify-self: center; }\
        .nym-hero-center { margin-bottom: 8px; }\
        .nym-container { padding: 16px; }\
        .nym-header { padding: 20px 0 24px; margin-bottom: 24px; }\
        .nym-status-hero { padding: 28px 18px; }\
        .nym-footer-info { flex-wrap: wrap; gap: 8px 24px; }\
        .nym-mode-switch { margin-top: -8px; }\
        .nym-othergw-sides { grid-template-columns: minmax(0, 1fr); }\
    }\
    /* Error strip inside the status hero */\
    .nym-error-strip { display: flex; align-items: center; gap: 14px; padding: 14px 18px; margin: 20px 0 0; border: 1px solid var(--danger); border-left-width: 3px; background: var(--danger-dim); border-radius: 8px; box-shadow: 0 0 24px rgba(255, 71, 87, 0.12); animation: errorSlide 240ms ease; text-align: left; }\
    .nym-error-strip.warning { border-color: var(--warning); background: var(--warning-dim); box-shadow: 0 0 24px rgba(255, 165, 2, 0.12); }\
    .nym-error-icon { font-size: 18px; color: var(--danger); flex-shrink: 0; line-height: 1; }\
    .nym-error-strip.warning .nym-error-icon { color: var(--warning); }\
    .nym-error-body { flex: 1; min-width: 0; }\
    .nym-error-heading { font-size: 11px; letter-spacing: var(--label-spacing); text-transform: uppercase; color: var(--danger); font-weight: 600; margin-bottom: 4px; }\
    .nym-error-strip.warning .nym-error-heading { color: var(--warning); }\
    .nym-error-detail { font-size: 12px; color: var(--text-primary); line-height: 1.5; }\
    .nym-error-action { flex-shrink: 0; }\
    @keyframes errorSlide { from { opacity: 0; transform: translateY(-8px); } to { opacity: 1; transform: translateY(0); } }\
    .nym-status-hero.error .nym-status-ring-outer { border-color: var(--danger); border-style: solid; animation: none; box-shadow: 0 0 20px rgba(255, 71, 87, 0.3); }\
    .nym-status-hero.error .nym-status-ring-inner { background: var(--danger-dim); }\
    .nym-status-hero.error .nym-status-label { color: var(--danger); }\
    .nym-log-controls { display: flex; align-items: center; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }\
    .nym-log-controls .nym-select { width: auto; flex: 0 0 auto; height: 36px; line-height: 36px; padding: 0 32px 0 14px; font-size: 12px; text-align: center; text-align-last: center; background-position: right 12px center; }\
    .nym-log-controls .nym-btn { height: 36px; padding: 0 14px; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }\
    .nym-log-controls .nym-btn-icon { padding: 0; width: 36px; flex: 0 0 36px; }\
    .nym-log-controls .nym-btn-icon svg { display: block; }\
    .nym-log-status { font-size: 11px; color: var(--text-muted); margin-left: auto; font-family: monospace; }\
    .nym-log-status.live::before { content: ""; display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: var(--nym-green); margin-right: 6px; vertical-align: middle; box-shadow: 0 0 6px var(--nym-green-glow); animation: pulse-ring 2s ease-out infinite; }\
    .nym-log-status.paused::before { content: ""; display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: var(--text-muted); margin-right: 6px; vertical-align: middle; }\
    .nym-log-viewer { background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 8px; padding: 12px 14px; max-height: 360px; overflow: auto; font-family: "SF Mono", "Fira Code", "JetBrains Mono", Consolas, monospace; font-size: 11px; line-height: 1.5; color: var(--text-primary); white-space: pre-wrap; word-break: break-all; }\
    .nym-log-viewer.empty { color: var(--text-muted); font-style: italic; }\
    .nym-log-viewer .nym-log-info { color: var(--nym-green); }\
    .nym-log-viewer .nym-log-warn { color: var(--warning); }\
    .nym-log-viewer .nym-log-error { color: var(--danger); }\
    .nym-log-viewer .nym-log-debug { color: var(--text-muted); }\
    .nym-log-viewer .nym-log-trace { color: var(--text-muted); opacity: 0.7; }\
    .nym-diag-controls { display: flex; align-items: center; gap: 16px; margin-bottom: 14px; flex-wrap: wrap; }\
    .nym-diag-check { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-secondary); cursor: pointer; }\
    .nym-diag-results { background: var(--bg-input); border: 1px solid var(--border-color); border-radius: 8px; padding: 14px 16px; max-height: 420px; overflow: auto; }\
    .nym-diag-results.empty { color: var(--text-muted); font-style: italic; font-size: 12px; }\
    .nym-diag-group { margin-bottom: 18px; }\
    .nym-diag-group:last-child { margin-bottom: 0; }\
    .nym-diag-group-title { font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--text-secondary); font-weight: 600; margin-bottom: 6px; }\
    .nym-diag-row { display: flex; gap: 10px; align-items: flex-start; padding: 8px 0; border-top: 1px solid var(--border-color); }\
    .nym-diag-chip { flex: 0 0 auto; font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 4px; font-family: monospace; line-height: 1.6; }\
    .nym-diag-chip.ok { background: var(--nym-green-dim); color: var(--nym-green); }\
    .nym-diag-chip.fail { background: var(--danger-dim); color: var(--danger); }\
    .nym-diag-row-body { min-width: 0; }\
    .nym-diag-row-label { font-size: 13px; color: var(--text-primary); }\
    .nym-diag-row-detail { font-size: 11px; color: var(--text-muted); margin-top: 2px; word-break: break-all; font-family: "SF Mono", "Fira Code", Consolas, monospace; }\
    .nym-diag-empty { color: var(--text-muted); font-style: italic; font-size: 12px; }\
'
});
