"""Authentication page: chooser, AWS bridge, generic SAML and OAuth views, icon and locale."""
import json
import os
import re

from .bridge import AHEAD, AWS_REGIONS, GROUP_COLOURS, PORTAL_RE

# The lab's time locale (en_GB.UTF-8 -> en-GB) for the page's times: the browser's own language
# is often en-US, which shows AM/PM; "C" or an unset locale leaves the browser's
_loc = (os.environ.get("LC_ALL") or os.environ.get("LC_TIME") or os.environ.get("LANG") or "").split(".")[0].replace("_", "-")
LOCALE = _loc if re.fullmatch(r"[a-z]{2,3}(-[A-Za-z0-9]{2,8})*", _loc) else ""


ICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" stroke-width="1.2" stroke-linejoin="round">
<g transform="translate(2.4 2.4) scale(0.85)">
<path d="M16 2.5 27.7 9.2 16 16 4.3 9.2z" fill="#ffb84d" stroke="#ffb84d"/>
<path d="M4.3 9.2 16 16v13.5L4.3 22.8z" fill="#f90" stroke="#f90"/>
<path d="M27.7 9.2 16 16v13.5l11.7-6.7z" fill="#c76f00" stroke="#c76f00"/></g></svg>"""


PAGE = r"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Authentication</title><link rel="icon" href="favicon">
<style>
/* fallbacks for a standalone tab; inside JupyterLab the lab's theme tokens are copied in */
:root{--jp-ui-font-family:system-ui,-apple-system,"Segoe UI",sans-serif;--jp-code-font-family:Menlo,Consolas,monospace;
--jp-ui-font-size0:11px;--jp-ui-font-size1:13px;--jp-ui-font-size2:15px;--jp-code-font-size:13px;--jp-border-radius:2px;
--jp-layout-color0:#fff;--jp-layout-color1:#fff;--jp-layout-color2:#eee;--jp-layout-color3:#bdbdbd;
--jp-ui-font-color0:rgba(0,0,0,1);--jp-ui-font-color1:rgba(0,0,0,.87);--jp-ui-font-color2:rgba(0,0,0,.54);
--jp-ui-inverse-font-color1:rgba(255,255,255,1);--jp-border-color1:#bdbdbd;--jp-border-color2:#e0e0e0;
--jp-brand-color1:#1976d2;--jp-success-color1:#388e3c;--jp-error-color1:#d32f2f;--jp-warn-color1:#f57c00;--jp-warn-color0:#ef6c00;
--al-grp-rose:#b3263f;--al-grp-peach:#a54a00;--al-grp-lemon:#7a6a00;--al-grp-mint:#2b7230;--al-grp-sky:#1a4d94;--al-grp-lavender:#5456f3;--al-acct-idle:5%;--al-acct-hover:12%;--al-acct-tint:24%;color-scheme:light;
--al-busy:color-mix(in srgb,var(--jp-brand-color1) 70%,var(--jp-ui-font-color0))}
@media (prefers-color-scheme: dark){:root:not([data-theme=light]){
--jp-layout-color0:#272b31;--jp-layout-color1:#31363e;--jp-layout-color2:#444b53;--jp-layout-color3:#5a636b;
--jp-ui-font-color0:#fff;--jp-ui-font-color1:rgba(255,255,255,.87);--jp-ui-font-color2:rgba(255,255,255,.54);
--jp-ui-inverse-font-color1:rgba(0,0,0,.8);--jp-border-color1:#4b535b;--jp-border-color2:#3d434a;
--jp-brand-color1:#5f97ec;--jp-success-color1:#5c9452;--jp-error-color1:#d16666;--jp-warn-color1:#e39a45;--jp-warn-color0:#e39a45;
--al-grp-rose:#ff8fa3;--al-grp-peach:#ffb27a;--al-grp-lemon:#e6d45c;--al-grp-mint:#7fd68f;--al-grp-sky:#66ccff;--al-grp-lavender:#9ea0ff;--al-acct-idle:2%;--al-acct-hover:6%;--al-acct-tint:10%;color-scheme:dark}}
:root[data-theme=dark]{
--jp-layout-color0:#272b31;--jp-layout-color1:#31363e;--jp-layout-color2:#444b53;--jp-layout-color3:#5a636b;
--jp-ui-font-color0:#fff;--jp-ui-font-color1:rgba(255,255,255,.87);--jp-ui-font-color2:rgba(255,255,255,.54);
--jp-ui-inverse-font-color1:rgba(0,0,0,.8);--jp-border-color1:#4b535b;--jp-border-color2:#3d434a;
--jp-brand-color1:#5f97ec;--jp-success-color1:#5c9452;--jp-error-color1:#d16666;--jp-warn-color1:#e39a45;--jp-warn-color0:#e39a45;
--al-grp-rose:#ff8fa3;--al-grp-peach:#ffb27a;--al-grp-lemon:#e6d45c;--al-grp-mint:#7fd68f;--al-grp-sky:#66ccff;--al-grp-lavender:#9ea0ff;--al-acct-idle:2%;--al-acct-hover:6%;--al-acct-tint:10%;color-scheme:dark}
*{box-sizing:border-box}
[hidden]{display:none!important}
html,body{margin:0;min-height:100%;background:var(--jp-layout-color0);color:var(--jp-ui-font-color1);
font-family:var(--jp-ui-font-family);font-size:var(--jp-ui-font-size1);
scrollbar-color:var(--jp-ui-font-color2) var(--jp-layout-color1);scrollbar-width:thin}
body{padding:16px 12px 40px}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-track{background:var(--jp-layout-color1)}
::-webkit-scrollbar-thumb{background:var(--jp-ui-font-color2);border:2px solid var(--jp-layout-color1);border-radius:4px;corner-shape:squircle}
.alw{width:100%;max-width:1180px;margin:0 auto;background:var(--jp-layout-color1);color:var(--jp-ui-font-color1);
border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);
box-shadow:0 2px 6px rgba(0,0,0,.1),0 18px 44px rgba(0,0,0,.12)}
.al-layout{display:grid;grid-template-columns:288px minmax(0,1fr);min-height:540px}
.al-side{display:flex;flex-direction:column;gap:10px;padding:10px 8px 8px;border-right:1px solid var(--jp-border-color2);min-width:0;max-height:calc(100vh - 56px);background:var(--jp-layout-color1)}
.al-side>.al-home,.al-side>.al-side-foot{flex:0 0 auto}
#groups{display:flex;flex-direction:column;gap:10px;flex:0 1 auto;min-height:0;overflow-y:auto;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:var(--jp-ui-font-color2) var(--jp-layout-color1)}
@media (max-width:800px){.al-side{max-height:min(calc(100vh - 56px),580px)}}
.al-home{display:flex;align-items:center;gap:8px;width:100%;height:30px;padding:0 10px;text-align:left;font:inherit;color:var(--jp-ui-font-color1);background:transparent;border:1px solid transparent;border-radius:var(--jp-border-radius);cursor:pointer}
.al-home:hover{background:color-mix(in srgb,var(--jp-layout-color2) 70%,transparent)}
.al-home.is-selected{background:color-mix(in srgb,var(--jp-brand-color1) 16%,transparent);border-color:color-mix(in srgb,var(--jp-brand-color1) 40%,transparent)}
.al-home-sub{margin-left:auto;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-group{display:flex;flex-direction:column;gap:2px;--grp:var(--jp-brand-color1);--grp-text:color-mix(in srgb,var(--jp-brand-color1) 40%,var(--jp-ui-font-color0))}
.al-group[data-colour=rose],.al-grow[data-colour=rose],.al-cfg-row[data-colour=rose]{--grp:var(--al-grp-rose)}
.al-group[data-colour=peach],.al-grow[data-colour=peach],.al-cfg-row[data-colour=peach]{--grp:var(--al-grp-peach)}
.al-group[data-colour=lemon],.al-grow[data-colour=lemon],.al-cfg-row[data-colour=lemon]{--grp:var(--al-grp-lemon)}
.al-group[data-colour=mint],.al-grow[data-colour=mint],.al-cfg-row[data-colour=mint]{--grp:var(--al-grp-mint)}
.al-group[data-colour=sky],.al-grow[data-colour=sky],.al-cfg-row[data-colour=sky]{--grp:var(--al-grp-sky)}
.al-group[data-colour=lavender],.al-grow[data-colour=lavender],.al-cfg-row[data-colour=lavender]{--grp:var(--al-grp-lavender)}
.al-group[data-colour],.al-grow[data-colour]{--grp-text:var(--grp)}
.al-group-head{display:flex;align-items:center;gap:6px;margin:2px 0;padding:3px 4px 3px 7px;font-size:var(--jp-ui-font-size0);font-weight:600;letter-spacing:1px;text-transform:uppercase;color:var(--grp-text);cursor:default}
.al-group-head:focus-visible{outline:1px solid var(--jp-brand-color1);outline-offset:1px;border-radius:var(--jp-border-radius)}
.al-group-kind{margin-left:auto;font-size:var(--jp-ui-font-size0);font-weight:400;letter-spacing:0;text-transform:none;color:var(--jp-ui-font-color2)}
.al-acct-wrap{padding:2px 4px}
.al-acct{display:flex;flex-direction:column;height:auto;gap:4px;width:100%;padding:7px 9px 7px 8px;text-align:left;font:inherit;color:var(--jp-ui-font-color1);
background:color-mix(in srgb,var(--grp) var(--al-acct-idle),var(--jp-layout-color1));border:1px solid color-mix(in srgb,var(--grp) 22%,var(--jp-border-color2));border-left:3px solid var(--grp);
border-radius:var(--jp-border-radius);cursor:pointer}
.al-acct:hover{background:color-mix(in srgb,var(--grp) var(--al-acct-hover),var(--jp-layout-color1));color:var(--jp-ui-font-color0)}
.al-acct.is-selected{background:color-mix(in srgb,var(--grp) var(--al-acct-tint),var(--jp-layout-color1));border-color:var(--grp);box-shadow:0 0 0 1px var(--grp);color:var(--jp-ui-font-color0)}
.al-acct-top{display:flex;align-items:center;gap:6px;min-width:0}
.al-acct-name{font-family:var(--jp-code-font-family);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.al-gist{margin-left:auto;flex:0 0 auto;display:inline-flex;align-items:center;gap:4px;font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.4px;color:var(--gc,var(--jp-ui-font-color2))}
.al-gist[data-status="ok"]{--gc:var(--jp-success-color1)}
.al-gist[data-status="expired"]{--gc:var(--jp-warn-color1)}
.al-gist[data-status="idle"]{--gc:var(--jp-ui-font-color2)}
.al-gist[data-status="busy"]{--gc:var(--al-busy)}
.al-gist-dot{width:6px;height:6px;border-radius:50%;background:var(--gc);flex:0 0 6px}
.al-acct-meter{display:flex;align-items:center;gap:6px;min-width:0}
.al-mini-meter{flex:0 0 64px;height:4px;border-radius:2px;overflow:hidden;background:color-mix(in srgb,var(--jp-ui-font-color2) 24%,transparent)}
.al-mini-fill{display:block;height:100%;background:var(--jp-brand-color1);border-radius:2px}
.al-acct-when{font-size:var(--jp-ui-font-size0);color:color-mix(in srgb,var(--jp-ui-font-color1) 40%,var(--jp-ui-font-color0));white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.al-acct[data-status="busy"] .al-acct-when{white-space:normal}
.al-acct-foot{display:flex;align-items:center;gap:6px;font-size:var(--jp-ui-font-size0);color:color-mix(in srgb,var(--jp-ui-font-color1) 40%,var(--jp-ui-font-color0))}
.al-auto{display:inline-flex;align-items:center;justify-content:center;flex:0 0 12px;width:12px;height:12px}
.al-auto svg{display:block;width:12px;height:12px;flex:0 0 12px}
.al-auto.on{color:color-mix(in srgb,var(--jp-success-color1) 70%,var(--jp-ui-font-color0))}
.al-auto.off{color:var(--jp-ui-font-color2)}
.al-auto.not-started{color:var(--jp-ui-font-color2)}
.al-auto.broken{color:var(--jp-warn-color1)}
.al-auto.failed{color:var(--jp-warn-color1)}
.al-foot-r{display:inline-flex;align-items:center;gap:6px;margin-left:auto;flex:0 0 auto;min-width:0;white-space:nowrap}
.al-tok{display:inline-flex;align-items:center;gap:4px;flex:0 0 auto}
.al-tok-ico{display:inline-flex;align-items:center;justify-content:center;flex:0 0 12px;width:12px;height:12px;color:var(--jp-brand-color1)}
.al-tok-ico svg{display:block;width:12px;height:12px;flex:0 0 12px}
.al-tok-cached{cursor:pointer}
.al-tok-cached:focus-visible{outline:1px solid var(--jp-brand-color1);outline-offset:1px}
.al-tok-cached.is-copied{color:var(--jp-success-color1)}
.al-tok-cached.is-copy-error{color:var(--jp-error-color1)}
.al-copy-cue{position:fixed;z-index:90;display:inline-flex;align-items:center;height:14px;padding:0 5px;border:1px solid var(--jp-success-color1);border-radius:3px;background:var(--jp-layout-color1);color:var(--jp-ui-font-color0);font:inherit;font-size:var(--jp-ui-font-size0);line-height:12px;white-space:nowrap;pointer-events:none;box-shadow:0 2px 6px color-mix(in srgb,var(--jp-ui-font-color0) 22%,transparent)}
.al-copy-cue.is-error{border-color:var(--jp-error-color1)}
.al-tok-vault{color:color-mix(in srgb,var(--jp-success-color1) 70%,var(--jp-ui-font-color1))}
.al-master{min-width:0}
.al-view-head{display:flex;align-items:flex-start;gap:10px;padding:12px 14px;background:var(--jp-layout-color2);border-bottom:1px solid var(--jp-border-color2)}
.al-view-title{font-size:var(--jp-ui-font-size2);font-weight:600;color:var(--jp-ui-font-color0)}
.al-acct-title{font-family:var(--jp-code-font-family);font-size:14px}
.al-view-sub{margin-top:2px;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-view-meta{margin-left:auto;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-band{display:flex;align-items:center;padding:4px 14px;background:var(--jp-layout-color2);border-top:1px solid var(--jp-layout-color3);
font-size:var(--jp-ui-font-size0);font-weight:600;text-transform:uppercase;letter-spacing:1px;color:var(--jp-ui-font-color1)}
.al-body{padding:8px 14px}
.al-row{display:flex;align-items:center;min-height:24px;gap:8px;min-width:0}
.al-row+.al-row{margin-top:4px}
.al-label{flex:0 0 96px;color:var(--jp-ui-font-color2)}
.al-value{flex:1;min-width:0;color:var(--jp-ui-font-color1)}
.al-value.on{color:var(--jp-success-color1)}
.al-tag{display:inline-block;padding:1px 6px;border-radius:var(--jp-border-radius);font-family:var(--jp-code-font-family);font-size:var(--jp-ui-font-size0);background:var(--jp-layout-color2);color:var(--jp-ui-font-color1)}
.al-detail{color:var(--jp-ui-font-color2);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.al-go{margin-left:auto;flex:0 0 auto}
.al-go-link{display:inline-flex;align-items:center;height:24px;padding:0 10px;border:1px solid var(--jp-brand-color1);border-radius:var(--jp-border-radius);background:transparent;color:color-mix(in srgb,var(--jp-brand-color1) 40%,var(--jp-ui-font-color0));font-weight:600;text-decoration:none}
.al-go-link:hover{background:color-mix(in srgb,var(--jp-brand-color1) 10%,transparent)}
#renew-now,#copy-secrets{flex:0 0 auto;height:auto;padding:0;border:0;border-radius:0;background:transparent;color:color-mix(in srgb,var(--jp-brand-color1) 40%,var(--jp-ui-font-color0));font:inherit;line-height:inherit;text-decoration:none;cursor:pointer}
#renew-now:hover,#copy-secrets:hover{background:transparent;text-decoration:underline}
#renew{min-width:0;overflow-wrap:anywhere}
#renew-cell{row-gap:4px}
.al-renew-act{display:inline-flex;align-items:center;flex:0 0 auto;min-width:0;max-width:100%;color:var(--jp-ui-font-color1);font-size:var(--jp-ui-font-size0);line-height:1.4;white-space:nowrap}
.al-line{display:flex;align-items:center;gap:8px}
.al-sub{color:var(--jp-ui-font-color2)}
.al-note{margin:6px 0 0 104px;font-size:var(--jp-ui-font-size0);line-height:1.5;color:var(--jp-ui-font-color2)}
input,textarea{width:100%;font:inherit;color:var(--jp-ui-font-color1);border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);background:color-mix(in srgb,black 4%,var(--jp-layout-color1));outline:none}
input{height:24px;padding:0 6px;font-family:var(--jp-code-font-family);font-size:var(--jp-ui-font-size0)}
textarea{height:64px;padding:4px 6px;resize:vertical;font-family:var(--jp-code-font-family);font-size:var(--jp-ui-font-size0)}
input:focus,textarea:focus{border-color:var(--jp-brand-color1)}
button{height:24px;padding:0 12px;font:inherit;border-radius:var(--jp-border-radius);cursor:pointer;border:1px solid var(--jp-border-color1);background:var(--jp-layout-color1);color:var(--jp-ui-font-color1)}
button:hover{background:color-mix(in srgb,var(--jp-layout-color2) 75%,var(--jp-layout-color1))}
button:disabled{opacity:.5;cursor:default}
.al-btn.accept{background:var(--jp-brand-color1);border-color:var(--jp-brand-color1);color:var(--jp-ui-inverse-font-color1);font-weight:600}
.al-btn.accept:hover{background:color-mix(in srgb,black 12%,var(--jp-brand-color1))}
button:focus-visible,a:focus-visible,summary:focus-visible,input:focus-visible{outline:1px solid var(--jp-brand-color1);outline-offset:1px}
.al-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:8px}
.al-badge{flex-shrink:0;white-space:nowrap;display:inline-flex;align-items:center;gap:6px;height:20px;padding:0 8px;border-radius:var(--jp-border-radius);
font-size:var(--jp-ui-font-size0);font-weight:600;text-transform:uppercase;letter-spacing:.5px;
--al-c:var(--jp-ui-font-color2);color:var(--al-c);background:color-mix(in srgb,var(--al-c) 14%,transparent)}
.al-badge::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--al-c)}
.al-badge[data-status=ok]{--al-c:var(--jp-success-color1)}
.al-badge[data-status=busy]{--al-c:var(--al-busy)}
.al-badge[data-status=busy]::before{animation:al-glow 1.2s ease-in-out infinite}
.al-badge[data-status=expired]{--al-c:var(--jp-warn-color1)}
.al-badge[data-status=error]{--al-c:var(--jp-error-color1)}
@keyframes al-glow{50%{box-shadow:0 0 0 3px color-mix(in srgb,var(--al-c) 35%,transparent)}}
/* time left of the credentials' total lifetime; brand colour, below a quarter left through orange to red */
.al-meter{position:relative;flex:0 0 140px;height:6px;border-radius:4px;corner-shape:squircle;background:color-mix(in srgb,var(--jp-ui-font-color2) 18%,transparent)}
.al-meter-fill{position:absolute;inset:0 auto 0 0;border-radius:4px;corner-shape:squircle}
/* while renewing the same fill becomes a 40% segment sliding left then right inside the track */
.al-meter.is-renewing .al-meter-fill{width:40%;background:var(--jp-brand-color1);animation:al-train 1.2s ease-in-out infinite alternate}
@keyframes al-train{from{transform:translateX(0)}to{transform:translateX(150%)}}
/* JupyterLab's own switch (@jupyterlab/ui-components Switch): same markup and rules */
.jp-switch{display:flex;align-items:center;padding-left:4px;padding-right:4px;font-size:var(--jp-ui-font-size1);background-color:transparent;color:var(--jp-ui-font-color1);border:none;height:20px}
.jp-switch:hover{background-color:transparent}
.jp-switch-track{cursor:pointer;background-color:var(--jp-switch-color,var(--jp-border-color1));transition:.4s;border-radius:34px;height:16px;width:35px;position:relative}
.jp-switch-track::before{content:'';position:absolute;height:10px;width:10px;margin:3px;left:0;background-color:var(--jp-ui-inverse-font-color1);transition:.4s;border-radius:50%}
.jp-switch[aria-checked='true'] .jp-switch-track{background-color:var(--jp-switch-true-position-color,var(--jp-warn-color0))}
.jp-switch[aria-checked='true'] .jp-switch-track::before{left:19px}
#cache{--jp-switch-true-position-color:var(--jp-brand-color1)}
.al-banner{white-space:pre-line;margin-top:8px;padding:6px 8px;border-radius:var(--jp-border-radius);color:var(--jp-ui-font-color1);
background:color-mix(in srgb,var(--jp-error-color1) 15%,transparent);border:1px solid color-mix(in srgb,var(--jp-error-color1) 35%,transparent)}
.al-steps{margin:0;padding:0;list-style:none;counter-reset:s}
.al-steps li{counter-increment:s;display:flex;gap:8px;line-height:1.5;color:var(--jp-ui-font-color1)}
.al-steps li+li{margin-top:6px}
.al-steps li::before{content:counter(s);flex:0 0 18px;height:18px;margin-top:1px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:var(--jp-ui-font-size0);font-weight:600;color:var(--jp-brand-color1);background:color-mix(in srgb,var(--jp-brand-color1) 14%,transparent)}
b{font-weight:600;color:var(--jp-ui-font-color0)}
.al-chip{display:inline-flex;align-items:center;gap:6px;height:20px;padding:0 8px;margin-top:6px;border-radius:var(--jp-border-radius);border:1px dashed var(--jp-brand-color1);color:color-mix(in srgb,var(--jp-brand-color1) 70%,var(--jp-ui-font-color0));text-decoration:none;font-weight:600;cursor:grab;background:color-mix(in srgb,var(--jp-brand-color1) 10%,transparent)}
.al-hint{font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2);margin-top:4px}
.al-bm{display:flex;align-items:center;gap:8px;margin-top:6px}
.al-bm .al-chip{margin-top:0}
.al-copy{height:20px;padding:0 8px;font-size:var(--jp-ui-font-size0)}
#token-status-row .al-line,#lasting-row .al-line{flex-wrap:wrap;row-gap:4px}
#lasting-row .al-label{line-height:1.2;overflow-wrap:anywhere}
#lasting-state,#cache-state{min-width:0;overflow-wrap:anywhere}
#token-status-row .al-line #token-status{flex:0 0 auto}
#lasting{--jp-switch-true-position-color:var(--jp-brand-color1)}
.al-approve{margin:6px 0 0;padding:6px 10px;border:1px solid var(--jp-border-color1);border-left:3px solid var(--jp-warn-color0);border-radius:4px;corner-shape:squircle;background:color-mix(in srgb,var(--jp-layout-color2) 45%,transparent);color:var(--jp-ui-font-color1)}
.al-approve-head{display:flex;align-items:baseline;gap:10px;min-width:0}
.al-approve-instr{flex:1 1 auto;min-width:0;font-size:var(--jp-ui-font-size0);line-height:1.35;color:color-mix(in srgb,var(--jp-ui-font-color1) 40%,var(--jp-ui-font-color0))}
.al-approve-main{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;margin-top:4px;min-width:0}
.al-approve-code{flex:1 1 auto;min-width:0;margin:0;font-family:var(--jp-code-font-family);font-size:19px;font-weight:700;line-height:1.2;letter-spacing:.08em;color:var(--jp-ui-font-color0);user-select:all;overflow-wrap:anywhere}
.al-approve-actions{flex:0 0 auto;display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:6px;margin-left:auto}
.al-approve-actions a,.al-approve-actions button{display:inline-flex;align-items:center;height:24px;padding:0 8px;font:inherit;font-size:var(--jp-ui-font-size0);border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);background:var(--jp-layout-color1);color:var(--jp-ui-font-color1);text-decoration:none}
.al-approve-actions a:hover,.al-approve-actions button:hover{background:color-mix(in srgb,var(--jp-layout-color2) 75%,var(--jp-layout-color1))}
.al-approve-expiry{flex:0 0 auto;margin-left:auto;font-size:var(--jp-ui-font-size0);line-height:1.35;color:color-mix(in srgb,var(--jp-ui-font-color1) 40%,var(--jp-ui-font-color0));white-space:nowrap}
details>summary{list-style:none;cursor:pointer;user-select:none}
details>summary::-webkit-details-marker{display:none}
details>summary::before{content:"\25B8";width:14px;flex:0 0 14px}
details[open]>summary::before{content:"\25BE"}
details>summary:hover{background:var(--jp-layout-color3)}
#paste-title{display:inline-flex;align-items:center;gap:4px;color:var(--jp-ui-font-color1)}
.al-paste{padding-top:6px}
</style><style>
.al-dash{display:flex;flex-direction:column;gap:10px;padding:12px 14px}
.al-tiles{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;font-family:Arial,sans-serif}
.al-tile{container-type:inline-size;min-width:0;display:flex;flex-direction:column;justify-content:center;gap:2px;padding:10px 12px;border:1px solid var(--jp-border-color2);border-radius:var(--jp-border-radius);background:color-mix(in srgb,var(--jp-layout-color2) 30%,transparent)}
.al-tile-k{display:block;font-size:clamp(7px,10cqw,11px);font-weight:600;line-height:1.25;letter-spacing:.4px;text-transform:uppercase;white-space:nowrap;color:var(--jp-ui-font-color1)}
.al-tile-v{display:block;font-size:clamp(22px,25cqw,28px);font-weight:700;line-height:1.15;color:var(--jp-ui-font-color0)}
.al-tile-v.ok{color:var(--jp-success-color1)}
.al-tile-v.warn{color:var(--jp-warn-color1)}
.al-cols{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.al-card{border:1px solid var(--jp-border-color2);border-radius:var(--jp-border-radius);overflow:hidden}
.al-card-head{padding:5px 10px;background:var(--jp-layout-color2);border-bottom:1px solid var(--jp-border-color2);font-size:var(--jp-ui-font-size0);font-weight:600;letter-spacing:.8px;text-transform:uppercase}
.al-card-body{padding:4px 10px}
.al-dash-row{display:flex;align-items:center;gap:8px;width:100%;padding:5px 0;background:transparent;border:0;color:var(--jp-ui-font-color1);font:inherit;text-align:left;cursor:pointer}
button.al-dash-row{height:auto;border-radius:0}
button.al-dash-row:hover{background:transparent}
.al-dash-row+.al-dash-row{border-top:1px solid var(--jp-border-color2)}
.al-dash-row .al-gist{margin-left:0}
.al-dash-row:hover .al-dash-name{text-decoration:underline}
.al-dash-name{font-family:var(--jp-code-font-family);font-size:12px}
.al-dash-when{margin-left:auto;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2);white-space:nowrap}
.al-dash-empty{padding:5px 0;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-grow{display:flex;align-items:center;gap:8px;padding:6px 0;--grp:var(--jp-brand-color1);--grp-text:color-mix(in srgb,var(--jp-brand-color1) 40%,var(--jp-ui-font-color0))}
.al-grow+.al-grow{border-top:1px solid var(--jp-border-color2)}
.al-gswatch{flex:0 0 10px;width:10px;height:10px;border-radius:2px;background:var(--grp)}
.al-gname{font-weight:600;color:var(--grp-text)}
.al-gmeta{font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-gstat{margin-left:auto;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2);white-space:nowrap}
.al-dash-hint{margin:0;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-config-body{display:flex;flex-direction:column;gap:6px;padding:10px 14px 12px}
.al-cfg-headrow{display:grid;grid-template-columns:185px minmax(0,1fr) 140px;gap:8px;align-items:center;padding:0 11px 2px;font-size:10px;font-weight:600;letter-spacing:.8px;text-transform:uppercase;color:var(--jp-ui-font-color2)}
.al-cfg-flabel{display:none}
.al-cfg-row{--grp:var(--jp-brand-color1);border:1px solid var(--jp-border-color2);border-radius:var(--jp-border-radius);background:var(--jp-layout-color1)}
.al-cfg-head{display:flex;align-items:center;gap:8px;width:100%;padding:7px 10px;font:inherit;color:var(--jp-ui-font-color1);text-align:left;background:transparent;border:none;border-radius:var(--jp-border-radius);cursor:pointer}
.al-cfg-head:hover{background:var(--jp-layout-color2)}
.al-cfg-profile{display:flex;align-items:center;gap:6px;flex:1;min-width:0;font-family:var(--jp-code-font-family);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.al-cfg-dot{flex:0 0 8px;width:8px;height:8px;border-radius:2px;background:var(--grp)}
.al-cfg-chip{flex:0 0 auto;padding:1px 6px;border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);corner-shape:squircle;font-size:10px;font-weight:600;letter-spacing:.4px;white-space:nowrap;color:var(--jp-ui-font-color1);background:color-mix(in srgb,var(--jp-ui-font-color0) 7%,transparent)}
.al-cfg-chip[data-state="ready"]{border-color:var(--jp-success-color1);background:color-mix(in srgb,var(--jp-success-color1) 13%,transparent)}
.al-cfg-chip[data-state="unconfigured"]{border-color:var(--jp-border-color1);color:var(--jp-ui-font-color2);background:color-mix(in srgb,var(--jp-ui-font-color2) 8%,transparent)}
.al-cfg-chip[data-state="dirty"]{border-color:var(--jp-warn-color1);color:var(--jp-ui-font-color0);background:color-mix(in srgb,var(--jp-warn-color1) 13%,transparent)}
.al-cfg-chevron{flex:0 0 auto;font-size:10px;color:var(--jp-ui-font-color2)}
.al-cfg-head[aria-expanded="true"] .al-cfg-chevron{transform:rotate(90deg)}
.al-cfg-body{display:grid;grid-template-columns:185px minmax(0,1fr) 140px;gap:8px;align-items:center;padding:8px 10px;border-top:1px solid var(--jp-border-color2)}
.al-cfg-row[data-dirty="1"]{border-color:color-mix(in srgb,var(--jp-warn-color1) 55%,var(--jp-border-color2))}
.al-cfg-row[data-dirty="1"] .al-cfg-head{background:color-mix(in srgb,var(--jp-warn-color1) 16%,var(--jp-layout-color0));color:var(--jp-ui-font-color0)}
.al-cfg-row[data-dirty="1"] .al-cfg-body{background:color-mix(in srgb,var(--jp-warn-color1) 11%,var(--jp-layout-color0))}
.al-cfg-row[data-dirty="1"] .al-cfg-glabel,.al-cfg-row[data-dirty="1"] .al-cfg-rlabel,.al-cfg-row[data-dirty="1"] .al-cfg-flabel,.al-cfg-row[data-dirty="1"] .al-cfg-auto-text{color:var(--jp-ui-font-color0)}
.al-cfg-actionbar{grid-column:1/-1;display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0}
.al-cfg-actions{display:flex;align-items:center;justify-content:flex-end;gap:6px;min-width:0}
.al-cfg-confirm{grid-column:1/-1;font-size:var(--jp-ui-font-size0);line-height:1.4;color:var(--jp-ui-font-color2)}
.al-cfg-rename-row{grid-column:1/-1;display:flex;flex-wrap:wrap;align-items:center;gap:6px;min-width:0}
.al-cfg-rlabel{font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-cfg-group-row,.al-cfg-category-row,.al-cfg-region-row{grid-column:1/-1;display:flex;align-items:center;gap:8px;min-width:0}
.al-cfg-glabel{flex:0 0 52px;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-cfg-group-row .al-combo,.al-cfg-category-row .al-combo,.al-cfg-region-row .al-combo{flex:1 1 auto;max-width:320px;min-width:0}
.al-cfg-rename-input{flex:1 1 160px;max-width:260px;min-width:0;width:auto}
.al-cfg-rename-confirm,.al-cfg-rename-cancel{height:24px;padding:0 10px;font-size:var(--jp-ui-font-size0)}
.al-select,.al-input{height:24px;width:100%;min-width:0;padding:0 6px;font:inherit;font-size:12px;color:var(--jp-ui-font-color1);background:color-mix(in srgb,var(--jp-ui-font-color0) 4%,var(--jp-layout-color1));border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);outline:none}
.al-input{font-family:var(--jp-code-font-family);font-size:var(--jp-ui-font-size0)}
.al-select:focus,.al-input:focus{border-color:var(--jp-brand-color1)}
.al-combo{position:relative;display:flex;min-width:0;width:100%;flex:1 1 auto}
.al-cfg-add-fields .al-combo{max-width:none;width:100%}
.al-combo .al-input{flex:1 1 auto;width:100%;min-width:0;padding-right:24px}
.al-combo-toggle{position:absolute;top:1px;right:1px;bottom:1px;width:22px;height:auto;padding:0;display:flex;align-items:center;justify-content:center;border:0;border-left:1px solid var(--jp-border-color2);border-radius:0 var(--jp-border-radius) var(--jp-border-radius) 0;background:transparent;color:var(--jp-ui-font-color2);font-size:9px;line-height:1;cursor:pointer}
.al-combo-toggle:hover{background:color-mix(in srgb,var(--jp-ui-font-color0) 8%,var(--jp-layout-color1));color:var(--jp-ui-font-color1)}
.al-combo-toggle span{display:inline-block}
.al-combo-toggle[aria-expanded="true"] span{transform:rotate(180deg)}
.al-combo-list{position:absolute;top:calc(100% + 2px);left:0;width:100%;z-index:30;margin:0;padding:4px;list-style:none;border:1px solid var(--jp-border-color1);border-radius:4px;corner-shape:squircle;background:var(--jp-layout-color1);box-shadow:0 4px 12px color-mix(in srgb,var(--jp-ui-font-color0) 18%,transparent);max-height:220px;overflow-y:auto;scrollbar-width:thin;scrollbar-color:var(--jp-ui-font-color2) var(--jp-layout-color1)}
.al-combo-opt{padding:5px 8px;border-radius:var(--jp-border-radius);font-family:var(--jp-ui-font-family);font-size:12px;line-height:1.4;color:var(--jp-ui-font-color1);cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.al-combo-opt:hover{background:color-mix(in srgb,var(--jp-brand-color1) 10%,transparent)}
.al-combo-opt[aria-selected="true"]{background:color-mix(in srgb,var(--jp-brand-color1) 10%,transparent);color:var(--jp-ui-font-color0);font-weight:600}
.al-combo-opt[aria-selected="true"]::before{content:"✓ ";color:var(--jp-brand-color1);font-weight:700}
.al-combo-opt[aria-selected="true"]:hover{background:color-mix(in srgb,var(--jp-brand-color1) 16%,transparent)}
.al-combo-opt.is-active,.al-combo-opt[aria-selected="true"].is-active{background:color-mix(in srgb,var(--jp-brand-color1) 20%,transparent);outline:1px solid color-mix(in srgb,var(--jp-brand-color1) 45%,transparent);outline-offset:-1px}
.al-combo-opt.is-new{color:var(--jp-ui-font-color2);font-style:italic}
.al-combo-opt.is-new:hover,.al-combo-opt.is-new.is-active{color:var(--jp-ui-font-color1)}
.al-combo[data-combo=method] .al-input{cursor:pointer}
.al-combo[data-combo=method] .al-combo-list{width:max-content;min-width:100%;max-width:calc(100vw - 16px)}
.al-cfg-auto{display:flex;align-items:center;gap:6px}
.al-cfg-auto-text{font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2);white-space:nowrap}
.al-cfg-auto-text.on{color:var(--jp-ui-font-color1)}
.al-cfg-auto-text.not-started{color:var(--jp-ui-font-color2)}
.al-cfg-auto-text.broken{color:var(--jp-warn-color1)}
.al-cfg-auto .jp-switch{--jp-switch-true-position-color:var(--jp-brand-color1)}
.al-cfg-save,.al-cfg-remove,.al-cfg-rename{height:24px;padding:0 10px;font-size:var(--jp-ui-font-size0)}
.al-cfg-remove{color:var(--jp-error-color1);border-color:color-mix(in srgb,var(--jp-error-color1) 45%,var(--jp-border-color1))}
.al-cfg-remove:hover{background:color-mix(in srgb,var(--jp-error-color1) 12%,var(--jp-layout-color1))}
.al-cfg-remove.confirming{background:var(--jp-error-color1);border-color:var(--jp-error-color1);color:var(--jp-ui-inverse-font-color1);font-weight:600}
.al-cfg-remove.confirming:hover{background:color-mix(in srgb,black 12%,var(--jp-error-color1))}
.al-config-foot{margin:2px 0 0;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-cfg-addbar{display:flex;justify-content:flex-start}
.al-cfg-addbtn{height:24px;padding:0 10px;font-size:var(--jp-ui-font-size0)}
.al-cfg-overlay{position:fixed;inset:0;z-index:70;display:flex;align-items:flex-start;justify-content:center;overflow-y:auto;padding:24px 16px;background:color-mix(in srgb,black 45%,transparent);scrollbar-width:thin;scrollbar-color:var(--jp-ui-font-color2) var(--jp-layout-color1)}
.al-cfg-help-overlay{z-index:75}
body.al-modal-open{overflow:hidden}
.al-cfg-add{position:relative;flex:0 0 auto;width:min(640px,100%);margin:auto;display:flex;flex-direction:column;gap:8px;min-width:0;padding:14px 16px;border:1px solid var(--jp-border-color1);border-radius:4px;corner-shape:squircle;background:var(--jp-layout-color1);color:var(--jp-ui-font-color1);box-shadow:0 4px 12px color-mix(in srgb,var(--jp-ui-font-color0) 18%,transparent);outline:none}
.al-cfg-add-fields{display:grid;grid-template-columns:170px minmax(0,1fr);gap:6px 8px;align-items:center;min-width:0}
.al-add-label{display:flex;align-items:center;gap:6px;white-space:nowrap;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.al-help-link{display:inline-flex;align-items:center;height:16px;padding:0 2px;border:0;background:transparent;font:inherit;font-size:10px;line-height:1;color:var(--jp-brand-color1);text-decoration:none;border-radius:2px;cursor:pointer}
.al-help-link:hover{text-decoration:underline}
.al-help-link:focus-visible{outline:2px solid var(--jp-brand-color1);outline-offset:1px}
.al-cfg-add-title{margin:0;font-size:var(--jp-ui-font-size2);font-weight:600;color:var(--jp-ui-font-color0)}
.al-cfg-add-head{display:flex;align-items:center;justify-content:space-between;gap:8px}
.al-cfg-add-foot{display:flex;align-items:center;gap:8px;margin-top:2px;position:relative;z-index:31;pointer-events:none}
.al-cfg-add-foot .al-btn{pointer-events:auto}
#cfg-add-cancel{margin-left:auto}
.al-cfg-help{max-height:calc(100vh - 48px);overflow:hidden}
.al-cfg-help-body{flex:1 1 auto;min-height:0;overflow-y:auto;padding-right:4px;font-size:var(--jp-ui-font-size1);line-height:1.5;overflow-wrap:anywhere;color:var(--jp-ui-font-color1);scrollbar-width:thin;scrollbar-color:var(--jp-ui-font-color2) var(--jp-layout-color1)}
.al-cfg-help-body h3{margin:12px 0 4px;font-size:var(--jp-ui-font-size1);font-weight:600;color:var(--jp-ui-font-color0)}
.al-cfg-help-body p{margin:0 0 6px}
.al-cfg-help-body ul{margin:0;padding-left:18px}
.al-cfg-help-body li{margin:3px 0;border-radius:var(--jp-border-radius)}
.al-cfg-help-body li.is-target{background:color-mix(in srgb,var(--jp-brand-color1) 12%,transparent);outline:2px solid color-mix(in srgb,var(--jp-brand-color1) 45%,transparent);outline-offset:2px}
.al-cfg-help-body code{font-family:var(--jp-code-font-family);font-size:var(--jp-ui-font-size0);padding:0 3px;border-radius:2px;background:color-mix(in srgb,var(--jp-ui-font-color0) 7%,var(--jp-layout-color1))}
.al-help-table{width:100%;border-collapse:collapse;font-size:var(--jp-ui-font-size0)}
.al-help-table th,.al-help-table td{padding:4px 6px;text-align:left;vertical-align:top;border-bottom:1px solid var(--jp-border-color2);overflow-wrap:anywhere}
.al-help-table th{font-weight:600;color:var(--jp-ui-font-color2)}
.al-foot{display:flex;align-items:center;justify-content:flex-start;gap:8px;padding:4px 8px;border-top:1px solid var(--jp-border-color2);border-radius:0 0 var(--jp-border-radius) var(--jp-border-radius)}
.al-foot-link{display:inline-flex;align-items:center;justify-content:center;gap:3px;padding:0 5px;height:18px;font:inherit;font-size:9px;color:var(--jp-brand-color1);background:transparent;border:1px solid transparent;border-radius:var(--jp-border-radius);corner-shape:squircle;cursor:pointer}
.al-foot-link:hover{background:color-mix(in srgb,var(--jp-brand-color1) 9%,var(--jp-layout-color1));border-color:var(--jp-border-color1);text-decoration:none}
.al-foot-link:focus-visible{outline:2px solid var(--jp-brand-color1);outline-offset:1px}
.al-foot-link.is-selected{background:transparent;border-color:transparent;text-decoration:none;font-weight:600}
.al-cmenu{position:fixed;z-index:80;min-width:176px;max-width:calc(100vw - 16px);max-height:calc(100vh - 16px);overflow-y:auto;padding:4px;background:var(--jp-layout-color1);color:var(--jp-ui-font-color1);border:1px solid var(--jp-border-color1);border-radius:4px;corner-shape:squircle;box-shadow:0 4px 12px color-mix(in srgb,var(--jp-ui-font-color0) 18%,transparent)}
.al-cmenu-head{padding:4px 8px 3px;font-size:10px;font-weight:600;letter-spacing:.8px;text-transform:uppercase;color:var(--jp-ui-font-color2)}
.al-cmenu-item{display:flex;align-items:center;gap:8px;width:100%;height:auto;padding:5px 8px;border:0;border-radius:var(--jp-border-radius);background:transparent;color:var(--jp-ui-font-color1);font:inherit;text-align:left;cursor:pointer;white-space:nowrap}
.al-cmenu-item:hover,.al-cmenu-item.is-active{background:color-mix(in srgb,var(--jp-brand-color1) 12%,transparent)}
.al-cmenu-item.is-selected{font-weight:600;color:var(--jp-ui-font-color0)}
.al-cmenu-item:focus-visible{outline:1px solid var(--jp-brand-color1);outline-offset:-1px}
.al-cmenu-sw{flex:0 0 12px;width:12px;height:12px;border-radius:2px;border:1px solid color-mix(in srgb,var(--jp-ui-font-color0) 18%,transparent)}
.al-cmenu-item[data-colour=rose] .al-cmenu-sw{background:var(--al-grp-rose)}
.al-cmenu-item[data-colour=peach] .al-cmenu-sw{background:var(--al-grp-peach)}
.al-cmenu-item[data-colour=lemon] .al-cmenu-sw{background:var(--al-grp-lemon)}
.al-cmenu-item[data-colour=mint] .al-cmenu-sw{background:var(--al-grp-mint)}
.al-cmenu-item[data-colour=sky] .al-cmenu-sw{background:var(--al-grp-sky)}
.al-cmenu-item[data-colour=lavender] .al-cmenu-sw{background:var(--al-grp-lavender)}
.al-cmenu-sw.is-default{background:transparent;border:1px dashed var(--jp-ui-font-color2)}
.al-cmenu-name{flex:1;min-width:0}
.al-cmenu-tick{flex:0 0 auto;font-size:11px;font-weight:700;color:var(--jp-brand-color1);visibility:hidden}
.al-cmenu-item.is-selected .al-cmenu-tick{visibility:visible}
.al-cmenu-sep{height:1px;margin:4px 0;background:var(--jp-border-color2)}
.al-cmenu-error{padding:4px 8px 2px;font-size:var(--jp-ui-font-size0);line-height:1.35;color:var(--jp-error-color1);white-space:normal}
@media (max-width:1040px){
.al-cfg-headrow{display:none}
.al-cfg-body{grid-template-columns:1fr;gap:4px}
.al-cfg-flabel{display:block}
.al-tiles{gap:8px}
.al-tile{padding:10px}
}
@media (max-width:900px){
.al-tiles{gap:6px}
.al-tile{padding:10px 6px}
}
@media (max-width:800px){
.al-layout{grid-template-columns:1fr}
.al-side{border-right:0;border-bottom:1px solid var(--jp-border-color2)}
.al-tiles{grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}
.al-tile{padding:10px 12px}
}
@media (max-width:760px){
body{padding:8px 6px 24px}
.al-tiles{grid-template-columns:repeat(2,minmax(0,1fr))}
.al-cols{grid-template-columns:1fr}
.al-line{flex-wrap:wrap}
.al-grow{flex-wrap:wrap}
.al-gstat{margin-left:0;white-space:normal}
.al-dash-row{flex-wrap:wrap}
.al-dash-when{margin-left:0;white-space:normal}
.al-acct-when{white-space:normal}
.al-note{margin-left:0}
.al-cfg-add-fields{grid-template-columns:1fr}
.al-approve-head{flex-wrap:wrap;row-gap:2px}
.al-approve-instr{flex:1 1 100%}
.al-approve-main{flex-direction:column;align-items:stretch;gap:6px}
.al-approve-actions{justify-content:flex-start;margin-left:0}
}
@media (max-width:360px){
.al-tiles{grid-template-columns:1fr}
}
.al-side-foot{margin-top:auto;padding:4px 8px 2px;border-top:1px solid var(--jp-border-color2);border-radius:0}
.al-side .al-home .ico{display:inline-flex;flex:0 0 14px;width:14px;height:14px}
.al-side .al-home .ico svg{display:block;width:14px;height:14px}
#groups[hidden]{display:none}
.chooser{padding:18px 20px 22px;background:var(--jp-layout-color0)}
.page-title{font-size:var(--jp-ui-font-size2);font-weight:600;color:var(--jp-ui-font-color0)}
.page-sub{margin:2px 0 0;font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color2)}
.chooser .page-sub{margin:4px 0 14px}
.bridge-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.bridge-card{display:flex;flex-direction:column;gap:8px;min-width:0;padding:12px;border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);background:var(--jp-layout-color1);cursor:pointer}
.bridge-card:hover{border-color:var(--jp-brand-color1)}
.bridge-card:focus-within{outline:1px solid var(--jp-brand-color1);outline-offset:1px}
.bridge-top{display:flex;align-items:center;gap:8px;min-width:0}
.bridge-top svg{flex:0 0 20px;width:20px;height:20px}
.bridge-name{font-size:var(--jp-ui-font-size1);font-weight:600;color:var(--jp-ui-font-color0);line-height:1.3}
.bridge-text{margin:0;flex:1;font-size:var(--jp-ui-font-size0);line-height:1.45;color:var(--jp-ui-font-color2)}
.bridge-foot{display:flex;align-items:center;gap:8px;min-width:0}
.bridge-foot .al-btn{margin-left:auto;flex:0 0 auto}
.bridge-status{min-width:0;overflow-wrap:anywhere}
.relay-page{min-width:0;padding:14px 16px 18px;background:var(--jp-layout-color0)}
.relay-head{max-width:440px;margin:0 auto 10px}
.relay-card{max-width:440px;margin:0 auto;border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);background:var(--jp-layout-color1);overflow:hidden}
.relay-status{display:flex;align-items:center;gap:6px;min-width:0;padding:7px 12px;background:var(--jp-layout-color2);border-bottom:1px solid var(--jp-border-color2);font-size:var(--jp-ui-font-size1)}
.relay-status-dot{flex:0 0 8px;width:8px;height:8px;border-radius:50%;background:var(--jp-ui-font-color2)}
.relay-status.is-ok .relay-status-dot{background:var(--jp-success-color1)}
.relay-status.is-busy .relay-status-dot{background:var(--al-busy)}
.relay-status.is-error .relay-status-dot{background:var(--jp-error-color1)}
.relay-status-text{min-width:0;overflow-wrap:anywhere}
.relay-body{display:flex;flex-direction:column;gap:12px;min-width:0;padding:12px 14px 14px}
.relay-field{min-width:0}
.relay-field label{display:block;margin-bottom:4px;font-size:var(--jp-ui-font-size0);font-weight:600;letter-spacing:1px;text-transform:uppercase;color:var(--jp-ui-font-color2)}
.relay-row{display:flex;align-items:center;gap:8px;min-width:0}
.relay-input{flex:1;min-width:0;height:24px;padding:0 6px;font-family:var(--jp-code-font-family);font-size:var(--jp-ui-font-size0);color:var(--jp-ui-font-color1);border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);background:color-mix(in srgb,var(--jp-ui-font-color0) 4%,var(--jp-layout-color1))}
.relay-input:read-only{background:var(--jp-layout-color2)}
.relay-input:focus{border-color:var(--jp-brand-color1);outline:none}
.relay-hint{margin:5px 0 0;font-size:var(--jp-ui-font-size0);line-height:1.45;color:var(--jp-ui-font-color2)}
.relay-fold{min-width:0;padding:0 10px 10px;border:1px solid var(--jp-border-color2);border-radius:var(--jp-border-radius)}
.relay-fold-head{display:flex;align-items:center;gap:8px;padding:7px 0;font-size:var(--jp-ui-font-size1);font-weight:600}
.relay-fold textarea{width:100%;height:72px;margin-bottom:8px;font-family:var(--jp-code-font-family);font-size:var(--jp-ui-font-size0)}
.relay-row .al-chip{margin-top:0}
.relay-delivered{font-weight:600;color:color-mix(in srgb,var(--jp-success-color1) 70%,var(--jp-ui-font-color0));white-space:nowrap}
#route-error{margin:8px 10px 0}
@media (max-width:760px){
.bridge-grid{grid-template-columns:1fr}
.relay-page{padding:12px 10px 16px}
.relay-row{flex-wrap:wrap}
.relay-input{flex:1 1 180px}
}
@media (max-width:360px){
.bridge-grid{grid-template-columns:1fr}
.al-layout{grid-template-columns:1fr}
.relay-row{flex-wrap:wrap}
.al-row{flex-wrap:wrap}
.al-value{flex-basis:100%}
}
</style></head>
<body><div class="alw" id="app" data-view="chooser">
<div class="al-banner" id="route-error" role="alert" hidden></div>
<section class="chooser" id="view-chooser" data-view-panel="chooser">
<div class="page-title" id="chooser-title">Choose a bridge</div>
<p class="page-sub">Each bridge keeps its own sign-in flow and its own page here.</p>
<div class="bridge-grid">
<div class="bridge-card" data-open-bridge="aws">
<div class="bridge-top"><svg viewBox="0 0 32 32" aria-hidden="true"><path fill="#ffb84d" d="M16 2.5 27.7 9.2 16 16 4.3 9.2z"/><path fill="#f90" d="M4.3 9.2 16 16v13.5L4.3 22.8z"/><path fill="#c76f00" d="M27.7 9.2 16 16v13.5l11.7-6.7z"/></svg><span class="bridge-name">AWS Authentication Bridge</span></div>
<p class="bridge-text">Signs in the configured AWS profiles: access portal tokens, Azure SAML passkey and static keys.</p>
<div class="bridge-foot"><span class="al-sub bridge-status" id="chooser-status-aws" role="status" aria-live="polite">No profiles yet</span><button class="al-btn accept" type="button" data-open-bridge="aws" aria-label="Open AWS Authentication Bridge">Open</button></div>
</div>
<div class="bridge-card" data-open-bridge="saml">
<div class="bridge-top"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 0h8l4 4v10a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V2a2 2 0 0 1 2-2z" fill="#c2500a"/><path d="M11 0v4h4z" fill="#ffc49b"/><path d="M5.5 7 3 9.5 5.5 12M10.5 7 13 9.5 10.5 12M9 6 7 13" fill="none" stroke="#fff" stroke-width="1.3"/></svg><span class="bridge-name">Generic SAML bridge</span></div>
<p class="bridge-text">Brings a SAMLResponse from a SAML provider back to a program in the lab.</p>
<div class="bridge-foot"><span class="al-sub bridge-status" id="chooser-status-saml" role="status" aria-live="polite">No sign-in waiting</span><button class="al-btn accept" type="button" data-open-bridge="saml" aria-label="Open Generic SAML bridge">Open</button></div>
</div>
<div class="bridge-card" data-open-bridge="oauth">
<div class="bridge-top"><svg viewBox="0 0 16 16" aria-hidden="true"><rect width="16" height="16" rx="2" fill="#1976d2"/><path d="M3 6h4v4H3zM7 8h7M10 8v3M13 8v4" fill="none" stroke="#fff" stroke-width="2"/></svg><span class="bridge-name">Generic OAuth bridge</span></div>
<p class="bridge-text">Brings an OAuth sign-in answer back to a program waiting on a localhost callback.</p>
<div class="bridge-foot"><span class="al-sub bridge-status" id="chooser-status-oauth" role="status" aria-live="polite">No sign-in waiting</span><button class="al-btn accept" type="button" data-open-bridge="oauth" aria-label="Open Generic OAuth bridge">Open</button></div>
</div>
</div>
</section>
<div id="bridge-views" hidden>
<div class="al-layout">
<nav class="al-side" aria-label="Bridges">
<button class="al-home" id="nav-aws" type="button" data-bridge-nav="aws"><span class="ico"><svg viewBox="0 0 32 32" aria-hidden="true"><path fill="#ffb84d" d="M16 2.5 27.7 9.2 16 16 4.3 9.2z"/><path fill="#f90" d="M4.3 9.2 16 16v13.5L4.3 22.8z"/><path fill="#c76f00" d="M27.7 9.2 16 16v13.5l11.7-6.7z"/></svg></span><span>AWS bridge</span><span class="al-home-sub" id="aws-count"></span></button>
<div id="groups"></div>
<button class="al-home" id="nav-saml" type="button" data-bridge-nav="saml"><span class="ico"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 0h8l4 4v10a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V2a2 2 0 0 1 2-2z" fill="#c2500a"/><path d="M11 0v4h4z" fill="#ffc49b"/><path d="M5.5 7 3 9.5 5.5 12M10.5 7 13 9.5 10.5 12M9 6 7 13" fill="none" stroke="#fff" stroke-width="1.3"/></svg></span><span>Generic SAML bridge</span></button>
<button class="al-home" id="nav-oauth" type="button" data-bridge-nav="oauth"><span class="ico"><svg viewBox="0 0 16 16" aria-hidden="true"><rect width="16" height="16" rx="2" fill="#1976d2"/><path d="M3 6h4v4H3zM7 8h7M10 8v3M13 8v4" fill="none" stroke="#fff" stroke-width="2"/></svg></span><span>Generic OAuth bridge</span></button>
<footer class="al-side-foot"><button class="al-foot-link" id="nav-config" type="button" title="Open configuration"><svg viewBox="0 0 24 24" width="10" height="10" fill="currentColor" aria-hidden="true"><path d="M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58c.18-.14.23-.41.12-.61l-1.92-3.32c-.12-.22-.37-.29-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.09.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58c-.18.14-.23.41-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z"/></svg>CONFIG</button></footer>
</nav>
<section class="al-master" aria-label="Bridge view">
<div class="al-view" id="view-aws" data-view-panel="aws" hidden>
<div class="al-view" id="view-dashboard"></div>
<div class="al-view" id="view-account" hidden></div>
<div class="al-view" id="view-config" hidden></div>
</div>
<section class="relay-page" id="view-saml" data-view-panel="saml" hidden aria-label="Generic SAML bridge">
<div class="relay-head">
<div class="page-title">Generic SAML bridge</div>
<p class="page-sub">Bring a SAMLResponse from a SAML provider to a program in the lab.</p>
</div>
<div class="relay-card" id="saml-card">
<div class="relay-status" id="saml-status" role="status" aria-live="polite"><span class="relay-status-dot" aria-hidden="true"></span><span class="relay-status-text" id="saml-status-text">Waiting for a sign-in address.</span></div>
<div class="relay-body">
<div class="relay-field">
<label for="saml-address">Sign-in address</label>
<div class="relay-row">
<input class="relay-input" id="saml-address" type="text" readonly aria-label="Sign-in address">
<button class="al-btn accept" id="saml-sign-in" type="button" data-relay-action="sign-in" data-relay-view="saml">Sign in</button>
<button class="al-btn" id="saml-reset" type="button" data-relay-action="reset" data-relay-view="saml" hidden>Start over</button>
</div>
<p class="relay-hint">The command prints this address when a program needs a SAML sign-in.</p>
</div>
<div class="relay-field">
<label>Bookmarklet</label>
<div class="relay-row"><a class="al-chip" id="saml-bm" href="#" title="Drag to the bookmarks bar">Sign-in to lab</a><button class="al-copy" type="button" data-copy="saml-bm" aria-label="Copy the Sign-in to lab bookmarklet">Copy</button></div>
<p class="relay-hint">Drag it to the bookmarks bar once. On the page that holds the SAML response, click it to send the SAMLResponse and RelayState back.</p>
</div>
<div class="relay-fold">
<div class="relay-fold-head"><span>2. Paste the answer</span></div>
<textarea id="saml-answer" aria-label="Answer of the sign-in" placeholder="Paste the SAMLResponse, or the form body that holds it"></textarea>
<div class="relay-row"><button class="al-btn accept" id="saml-deliver" type="button" data-relay-action="deliver" data-relay-view="saml">Deliver</button><span class="relay-delivered" id="saml-delivered" hidden>✓ Delivered</span></div>
</div>
</div>
</div>
</section>
<section class="relay-page" id="view-oauth" data-view-panel="oauth" hidden aria-label="Generic OAuth bridge">
<div class="relay-head">
<div class="page-title">Generic OAuth bridge</div>
<p class="page-sub">Bring an OAuth sign-in answer to a program waiting on a localhost callback.</p>
</div>
<div class="relay-card" id="oauth-card">
<div class="relay-status" id="oauth-status" role="status" aria-live="polite"><span class="relay-status-dot" aria-hidden="true"></span><span class="relay-status-text" id="oauth-status-text">Waiting for a sign-in address.</span></div>
<div class="relay-body">
<div class="relay-field">
<label for="oauth-address">Sign-in address</label>
<div class="relay-row">
<input class="relay-input" id="oauth-address" type="text" readonly aria-label="Sign-in address">
<button class="al-btn accept" id="oauth-sign-in" type="button" data-relay-action="sign-in" data-relay-view="oauth">Sign in</button>
<button class="al-btn" id="oauth-reset" type="button" data-relay-action="reset" data-relay-view="oauth" hidden>Start over</button>
</div>
<p class="relay-hint">The program in the lab waits on a localhost port; the extension hands the returned address to it.</p>
</div>
<div class="relay-field">
<label>Bookmarklet</label>
<div class="relay-row"><a class="al-chip" id="oauth-bm" href="#" title="Drag to the bookmarks bar">Sign-in to lab</a><button class="al-copy" type="button" data-copy="oauth-bm" aria-label="Copy the Sign-in to lab bookmarklet">Copy</button></div>
<p class="relay-hint">Drag it to the bookmarks bar once. On the page that says it cannot connect, click it to send the address back.</p>
</div>
<div class="relay-fold">
<div class="relay-fold-head"><span>2. Paste the answer</span></div>
<textarea id="oauth-answer" aria-label="Answer of the sign-in" placeholder="Paste the address of the last sign-in page"></textarea>
<div class="relay-row"><button class="al-btn accept" id="oauth-deliver" type="button" data-relay-action="deliver" data-relay-view="oauth">Deliver</button><span class="relay-delivered" id="oauth-delivered" hidden>✓ Delivered</span></div>
</div>
</div>
</div>
</section>
</section>
</div>
</div>
</div>
<script>
const TOKENS = ['--jp-ui-font-family','--jp-code-font-family','--jp-ui-font-size0','--jp-ui-font-size1','--jp-ui-font-size2',
  '--jp-code-font-size','--jp-border-radius','--jp-layout-color0','--jp-layout-color1','--jp-layout-color2','--jp-layout-color3',
  '--jp-ui-font-color0','--jp-ui-font-color1','--jp-ui-font-color2','--jp-ui-inverse-font-color1','--jp-border-color1',
  '--jp-border-color2','--jp-brand-color1','--jp-success-color1','--jp-error-color1','--jp-warn-color1','--jp-warn-color0'];
function parentThemeLight() {  // same-origin iframe in JupyterLab: read the lab's theme
  try {
    if (window.parent !== window) {
      const pb = window.parent.document.body;
      const attr = pb && pb.getAttribute('data-jp-theme-light');
      if (attr === 'true') return true;
      if (attr === 'false') return false;
      const cs = getComputedStyle(window.parent.document.documentElement);
      const bg = cs.getPropertyValue('--jp-layout-color0').trim();
      const hex = bg.match(/^#([0-9a-f]{6})$/i);
      if (hex) { const n = parseInt(hex[1], 16); return ((n >> 16 & 255) * .299 + (n >> 8 & 255) * .587 + (n & 255) * .114) >= 128; }
      const rgb = bg.match(/^rgba?\((\d+)[,\s]+(\d+)[,\s]+(\d+)/);
      if (rgb) return (rgb[1] * .299 + rgb[2] * .587 + rgb[3] * .114) >= 128;
    }
  } catch (e) {}
  return null;
}
function applyTheme() {
  const inLab = parentThemeLight();
  const dark = inLab === null ? matchMedia('(prefers-color-scheme: dark)').matches : !inLab;
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}
function syncTheme() {
  try {
    if (window.parent !== window) {
      const cs = getComputedStyle(window.parent.document.documentElement);
      for (const t of TOKENS) { const v = cs.getPropertyValue(t).trim(); if (v) document.documentElement.style.setProperty(t, v); }
    }
  } catch (e) {}
  applyTheme();
}
syncTheme();
try {
  new MutationObserver(() => { syncTheme(); setTimeout(syncTheme, 400); setTimeout(syncTheme, 1500); })
    .observe(window.parent.document.body, {attributes: true});
} catch (e) {}
try { matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme); } catch (e) {}

const $ = id => document.getElementById(id);
const xsrf = (document.cookie.match(/(?:^|; )_xsrf=([^;]*)/) || [])[1] || '';
const ROUTE_FAILED = new Map();
function showRouteError(action, status) {
  ROUTE_FAILED.set(action, status);
  const el = $('route-error'); if (!el) return;
  el.textContent = 'auth/' + action + ' unavailable (' + status + ')';
  el.hidden = false;
}
function clearRouteError(action) {
  if (!ROUTE_FAILED.delete(action)) return;
  const el = $('route-error'); if (!el) return;
  if (!ROUTE_FAILED.size) { el.hidden = true; el.textContent = ''; }
  else { const last = [...ROUTE_FAILED.entries()].pop(); el.textContent = 'auth/' + last[0] + ' unavailable (' + last[1] + ')'; }
}
async function authFetch(route, opts) {  // a missing or unreachable auth route becomes one terse line naming it
  const action = String(route).split('?')[0];
  let r;
  try { r = await fetch(route, opts); }
  catch (e) { showRouteError(action, 'network'); throw 'auth/' + action + ' unavailable (network)'; }
  if (r.status === 404) { showRouteError(action, '404'); throw 'auth/' + action + ' unavailable (404)'; }
  if (r.ok) clearRouteError(action);
  return r;
}
async function readJson(r, fallback) {
  return r.json().catch(() => ({error: fallback || ('HTTP ' + r.status)}));
}
async function postJson(route, body, headers, fallback) {
  const h = {'Content-Type': 'application/json', 'X-XSRFToken': xsrf, ...(headers || {})};
  const r = await authFetch(route, {method: 'POST', headers: h, body: JSON.stringify(body)});
  return {r: r, j: await readJson(r, fallback)};
}
const PORTAL_RE = __PORTAL_RE__;
const AWS_REGIONS = __AWS_REGIONS__;
const GROUP_COLOURS = __GROUP_COLOURS__;
const RENEW_AHEAD_MS = __RENEW_AHEAD_MS__;
const REGION_PLACEHOLDER = 'Pick or type a region';
const PORTAL_WAIT = 'Waiting for the bookmark on the access portal page';
const SAML_WAIT = 'Waiting for the bookmark on the AWS page Select a role';
const APPROVAL_WAIT = 'Waiting for approval';
const METHODS = {
  'saml-passkey': {label: 'Azure SAML · passkey (bridge)', short: 'Azure SAML',
    fallback: 'Azure SAML · password + MFA (azlogin), only for a password + phone MFA account',
    why: 'The Azure account demands a passkey; the bridge receives the SAML response from the bookmarklet.'},
  'saml-azlogin': {label: 'Azure SAML · password + MFA (azlogin)', short: 'Azure SAML',
    fallback: 'Azure SAML · passkey (bridge), only for a passkey-only Azure account',
    why: 'azlogin runs headless Chrome with the Azure password and phone MFA; the bridge is not involved.'},
  'portal-token': {label: 'Access portal · token (bridge)', short: 'Portal token',
    fallback: 'Access keys: duration set in AWS, no renewal',
    why: 'The bookmarklet sends the portal token; auto-renew renews credentials until the portal session ends.'},
  'static-vault': {label: 'Static key · vault', short: 'Static key',
    fallback: 'Azure SAML or access portal token through the bridge',
    why: 'The static key lives in the passkey vault and is read by aws-credential-vault; no session or renewal.'}
};
const METHOD_KEYS = Object.keys(METHODS);
const DEFAULT_METHOD = {saml: 'saml-passkey', portal: 'portal-token', static: 'static-vault'};
const GROUP_PLACEHOLDER = 'Pick or type a group';
const CATEGORY_PLACEHOLDER = 'Pick or type a category';
const CATEGORY_TITLE = 'Category of the secrets of this profile in the vault: pick one or type a new one; empty keeps the category of existing entries and puts new ones in infrastructure';
const COLOUR_NAMES = {rose: 'Red', peach: 'Orange', lemon: 'Yellow', mint: 'Green', sky: 'Blue', lavender: 'Purple'};
const COLOUR_SCHEMES = GROUP_COLOURS.map(id => ({id: id, name: COLOUR_NAMES[id] || id}));
const USER_KEY = ['azure', 'default', 'username'].join('_');
let profiles = [], selected = null, configOpen = false, updatedAt = null, pasteDraft = '', loadFailed = '';
let groupColours = {};
let vaultCategories = [];  // category names of the vault, empty while it is locked
let candidates = [], addOpen = false, addMethod = 'saml-passkey', helpOpen = false, helpTrigger = null;
let suppressComboFocus = false;
const signing = {};
const renewing = new Set();  // profiles with a POST /renew request pending
const CACHED_ICON_LABEL = 'Cached secret in bridge memory - click to copy';
const COPY_SECRETS_TITLE = 'copy secrets';
const SECRET_COPY_MS = 1500;
let copyCueEl = null;
const SIGNIN_ABANDON_MS = 60000;  // how long the three bridges show that they wait; a later answer is still taken
const SIGNIN_TIMERS = {};  // profile -> abandonment timer started by waitForSignIn()
const signInOpened = {};  // profile kind -> profile whose sign-in page opened last: an answer of that kind is its answer, also after the timer
const DEVICE = {};  // profile -> {url, user_code, deadline, timer, tick} for a pending auto-renew approval
function clearSignInTimer(name) {
  const t = SIGNIN_TIMERS[name];
  if (t) { clearTimeout(t); delete SIGNIN_TIMERS[name]; }
}
function startSignInTimer(name, step) {
  clearSignInTimer(name);
  const id = setTimeout(() => {
    const own = Object.keys(SIGNIN_TIMERS).find(n => SIGNIN_TIMERS[n] === id);  // a rename moves the timer to the new name
    if (!own) return;
    delete SIGNIN_TIMERS[own];
    if (signing[own] !== step) return;
    delete signing[own];
    renderOpenView();
  }, SIGNIN_ABANDON_MS);
  SIGNIN_TIMERS[name] = id;
}
function clearWaits(step, keepName) {
  for (const name of Object.keys(signing)) {
    if (name !== keepName && signing[name] === step) {
      delete signing[name];
      clearSignInTimer(name);
    }
  }
}
function renameSignIn(name, next) {  // the wait, its timer and the answer stay with the renamed profile
  if (next === name) return;
  for (const kind of Object.keys(signInOpened)) if (signInOpened[kind] === name) signInOpened[kind] = next;
  if (SIGNIN_TIMERS[name]) { SIGNIN_TIMERS[next] = SIGNIN_TIMERS[name]; delete SIGNIN_TIMERS[name]; }
  if (signing[name] && signing[name] !== APPROVAL_WAIT) { signing[next] = signing[name]; delete signing[name]; }  // the bridge drops a pending approval at a rename: its poll ends that entry
}
function openerGone(kind) {  // the profile that opened the sign-in was removed: its answer goes to no other profile
  const name = signInOpened[kind];
  return !!name && !grouped().some(p => p.kind === kind && p.name === name);
}

const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
function hm(t) { return new Date(t).toLocaleTimeString('__LOCALE__' || [], {hour: '2-digit', minute: '2-digit'}); }
function left(ms) { const m = Math.round(ms / 60000); return m >= 60 ? Math.floor(m / 60) + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '') : m + ' min'; }
function meterColour(share) {
  const t = share >= .25 ? 0 : 1 - share / .25;
  return t <= .5 ? `color-mix(in srgb, var(--jp-warn-color1) ${t * 200}%, var(--jp-brand-color1))`
    : `color-mix(in srgb, var(--jp-error-color1) ${(t - .5) * 200}%, var(--jp-warn-color1))`;
}
function normGroup(g) { return String(g == null ? '' : g).trim().replace(/\s+/g, ' '); }
function groupKey(p) { return normGroup(p.group).toLowerCase(); }  // empty: the profile is not configured
function groupLabel(key) { return normGroup(profiles.find(p => groupKey(p) === key).group); }
function grouped() { return profiles.filter(groupKey); }
function configured(p) {
  if (!groupKey(p)) return false;
  const m = methodKeyOf(p);
  return !!p.setup_link_set || m === 'saml-azlogin' || m === 'static-vault';
}
function groupOptions() {
  return [...new Set(groups().map(g => g.label))];
}
function categoryOptions() {  // one row per category regardless of letter case, in the spelling of the vault
  const names = new Map();
  for (const n of [...vaultCategories, ...profiles.map(p => p.vault_category), 'infrastructure']) {
    if (n && !names.has(n.toLowerCase())) names.set(n.toLowerCase(), n);
  }
  return [...names.values()].sort((a, b) => a.localeCompare(b));
}
function storeGroupColours(colours) {
  const out = {};
  if (colours && typeof colours === 'object' && !Array.isArray(colours)) {
    for (const [k, v] of Object.entries(colours)) {
      if (COLOUR_SCHEMES.some(s => s.id === v)) out[String(k).toLowerCase()] = v;
    }
  }
  groupColours = out;
}
function groupColour(key) {
  const c = groupColours[key];
  return COLOUR_SCHEMES.some(s => s.id === c) ? c : '';
}
function colourAttr(key) {
  const c = groupColour(key);
  return c ? ` data-colour="${esc(c)}"` : '';
}
function groups() {
  const out = [];
  for (const p of grouped()) {
    const key = groupKey(p);
    let g = out.find(x => x.key === key);
    if (!g) { g = {key: key, label: groupLabel(key), profiles: []}; out.push(g); }
    g.profiles.push(p);
  }
  for (const g of out) {
    const kinds = new Set(g.profiles.map(p => p.kind));
    g.kind = kinds.size === 1 ? kindName(g.profiles[0].kind) : 'Bridge profiles';
  }
  return out;
}
function comboParts(input) {
  const combo = input && input.closest('.al-combo');
  if (!combo) return null;
  return {combo: combo, toggle: combo.querySelector('.al-combo-toggle'), list: combo.querySelector('.al-combo-list')};
}
function comboKind(input) {
  const combo = input && input.closest('.al-combo');
  return combo && combo.dataset.combo ? combo.dataset.combo : 'group';
}
function methodValue(control) {
  const k = control && control.dataset ? control.dataset.value : '';
  return METHODS[k] ? k : 'saml-passkey';
}
function setMethodValue(control, key) {
  if (!control) return;
  const k = METHODS[key] ? key : 'saml-passkey';
  control.dataset.value = k;
  control.value = METHODS[k].label;
}
function comboEntries(input) {
  const kind = comboKind(input);
  if (kind === 'method') {
    const current = methodValue(input);
    return {kind: kind, items: METHOD_KEYS.map(k => ({value: k, text: METHODS[k].label, isNew: false})),
      selected: it => it.value === current};
  }
  const raw = input.value.trim(), rl = raw.toLowerCase();
  const q = input.dataset.comboAll === '1' ? '' : raw, ql = q.toLowerCase();
  if (kind === 'region') {
    const all = AWS_REGIONS;
    const matches = ql ? all.filter(n => n.toLowerCase().includes(ql)) : all.slice();
    if (ql) matches.sort((a, b) => (a.toLowerCase().startsWith(ql) ? 0 : 1) - (b.toLowerCase().startsWith(ql) ? 0 : 1));
    const exact = rl ? all.find(n => n.toLowerCase() === rl) || null : null;
    const items = matches.map(n => ({value: n, text: n, isNew: false}));
    if (raw && !exact) items.push({value: raw, text: '+ Use region "' + raw + '"', isNew: true});
    return {kind: kind, items: items, selected: it => !it.isNew && !!exact && it.value.toLowerCase() === rl};
  }
  const all = kind === 'profile' ? candidates.map(c => c.name) : kind === 'category' ? categoryOptions() : groupOptions();
  const matches = ql ? all.filter(n => n.toLowerCase().includes(ql)) : all.slice();
  if (ql) matches.sort((a, b) => (a.toLowerCase().startsWith(ql) ? 0 : 1) - (b.toLowerCase().startsWith(ql) ? 0 : 1));
  const exact = rl ? all.find(n => n.toLowerCase() === rl) || null : null;
  const items = matches.map(n => ({value: n, text: n, isNew: false}));
  if (raw && !exact) items.push({value: input.value, text: '+ Use new ' + kind + ' "' + raw + '"', isNew: true});
  return {kind: kind, items: items, selected: it => !it.isNew && !!exact && it.value.toLowerCase() === rl};
}
function renderCombo(input) {
  const parts = comboParts(input); if (!parts) return;
  const list = parts.list, e = comboEntries(input);
  const raw = list.dataset.active, active = raw === undefined ? -1 : Number(raw);
  list.innerHTML = e.items.map((it, i) =>
    `<li class="al-combo-opt${it.isNew ? ' is-new' : ''}${i === active ? ' is-active' : ''}" id="${esc(list.id)}-opt-${i}" role="option" data-value="${esc(it.value)}" aria-selected="${e.selected(it) ? 'true' : 'false'}">${esc(it.text)}</li>`).join('');
  if (active >= 0 && active < e.items.length) input.setAttribute('aria-activedescendant', list.children[active].id);
  else { delete list.dataset.active; input.removeAttribute('aria-activedescendant'); }
}
function fitComboList(input) {
  const parts = comboParts(input); if (!parts || comboKind(input) !== 'method') return;
  parts.list.style.maxWidth = '';
  const box = input.closest('.al-cfg-row, .al-cfg-add');
  const limit = Math.min(window.innerWidth - 8, box ? box.getBoundingClientRect().right - 2 : window.innerWidth - 8);
  const left = parts.combo.getBoundingClientRect().left;
  parts.list.style.maxWidth = Math.max(parts.combo.getBoundingClientRect().width, limit - left) + 'px';
}
function openCombo(input, all) {
  const parts = comboParts(input); if (!parts) return;
  if (!parts.list.hidden && comboKind(input) !== 'method') return;
  closeAllCombos(input);
  delete parts.list.dataset.active;
  if (all === false) delete input.dataset.comboAll; else input.dataset.comboAll = '1';
  renderCombo(input);
  parts.list.hidden = false;
  fitComboList(input);
  const cur = parts.list.querySelector('[aria-selected="true"]');
  parts.list.scrollTop = cur ? cur.offsetTop - (parts.list.clientHeight - cur.offsetHeight) / 2 : 0;
  input.setAttribute('aria-expanded', 'true');
  if (parts.toggle) parts.toggle.setAttribute('aria-expanded', 'true');
}
function closeCombo(input) {
  const parts = comboParts(input); if (!parts) return;
  parts.list.hidden = true;
  delete parts.list.dataset.active;
  delete input.dataset.comboAll;
  input.removeAttribute('aria-activedescendant');
  input.setAttribute('aria-expanded', 'false');
  if (parts.toggle) parts.toggle.setAttribute('aria-expanded', 'false');
}
function closeAllCombos(except) {
  document.querySelectorAll('.al-combo [role="combobox"]').forEach(inp => { if (inp !== except) closeCombo(inp); });
}
function refreshCombos() {
  document.querySelectorAll('.al-combo [role="combobox"]').forEach(inp => {
    if (!inp.isConnected || inp.closest('[hidden]')) return;
    const parts = comboParts(inp); if (!parts || parts.list.hidden) return;
    delete parts.list.dataset.active;
    renderCombo(inp);
    fitComboList(inp);
  });
}
function setComboActive(input, idx) {
  const parts = comboParts(input); if (!parts) return;
  const opts = [...parts.list.children];
  opts.forEach((o, i) => o.classList.toggle('is-active', i === idx));
  if (idx >= 0 && opts[idx]) {
    parts.list.dataset.active = String(idx);
    input.setAttribute('aria-activedescendant', opts[idx].id);
    opts[idx].scrollIntoView({block: 'nearest'});
  } else { delete parts.list.dataset.active; input.removeAttribute('aria-activedescendant'); }
}
function selectComboOption(input, opt) {
  const val = opt.dataset.value != null ? opt.dataset.value : opt.textContent, kind = comboKind(input);
  if (['region', 'group', 'category'].includes(kind) && val === input.value) { input.focus(); closeCombo(input); return; }
  if (kind === 'method') setMethodValue(input, val);
  else input.value = val;
  input.dispatchEvent(new Event('input', {bubbles: true}));
  input.dispatchEvent(new Event('change', {bubbles: true}));
  input.focus();
  closeCombo(input);
}
function kindName(kind) { return kind === 'portal' ? 'Access portal' : kind === 'static' ? 'Static key' : 'Azure SAML'; }
function kindLabel(p) { return kindName(p.kind); }
function methodOf(p) { return METHODS[p.method] || METHODS[DEFAULT_METHOD[p.kind] || 'saml-passkey']; }
function methodKeyOf(p) {
  if (METHODS[p.method]) return p.method;
  return p.kind === 'portal' ? 'portal-token' : p.kind === 'static' ? 'static-vault' : 'saml-passkey';
}
function methodComboHtml(id, listId, key, label, title) {
  const k = METHODS[key] ? key : 'saml-passkey';
  return `<div class="al-combo" data-combo="method">` +
    `<input class="al-input al-select" id="${esc(id)}" type="text" readonly inputmode="none" autocomplete="off" role="combobox" aria-autocomplete="none" aria-haspopup="listbox" aria-expanded="false" aria-controls="${esc(listId)}" data-value="${esc(k)}" value="${esc(METHODS[k].label)}" aria-label="${esc(label)}" title="${esc(title)}">` +
    `<button class="al-combo-toggle" type="button" aria-label="Show method options" title="Show method options" aria-expanded="false" aria-controls="${esc(listId)}"><span aria-hidden="true">▾</span></button>` +
    `<ul class="al-combo-list" id="${esc(listId)}" role="listbox" aria-label="Authentication method options" hidden></ul>` +
  `</div>`;
}
function textComboHtml(kind, placeholder, id, listId, label, title, value, inputClass) {
  return `<div class="al-combo" data-combo="${kind}">` +
    `<input class="${esc(inputClass || 'al-input')}" id="${esc(id)}" type="text" autocomplete="off" role="combobox" aria-autocomplete="list" aria-haspopup="listbox" aria-expanded="false" aria-controls="${esc(listId)}" value="${esc(value || '')}" placeholder="${esc(placeholder)}" aria-label="${esc(label)}" title="${esc(title)}">` +
    `<button class="al-combo-toggle" type="button" aria-label="Show ${kind} options" title="Show ${kind} options" aria-expanded="false" aria-controls="${esc(listId)}"><span aria-hidden="true">▾</span></button>` +
    `<ul class="al-combo-list" id="${esc(listId)}" role="listbox" aria-label="${kind[0].toUpperCase() + kind.slice(1)} options" hidden></ul>` +
  `</div>`;
}
function current() { return grouped().find(p => p.name === selected); }
function shows(name) { return !configOpen && selected === name; }
function bannerOf(name) { return shows(name) ? $('error') : null; }  // null for showReason(): a late result of one profile is not drawn on another
function autoEligible(p) {
  return !!p && p.kind === 'portal' && methodKeyOf(p) === 'portal-token';
}
function autoStateOf(p, on) {
  if (!autoEligible(p)) return null;
  if (!on) return 'off';
  if (p.token) return 'on';
  return p.expires || p.refresh_token ? 'broken' : 'not-started';
}
function stateOf(p, now) {
  const endMs = p.expires ? new Date(p.expires) - now : null;
  const total = p.expires && p.issued ? new Date(p.expires) - new Date(p.issued) : 0;
  const ms = endMs === null ? 0 : endMs;
  const share = p.expires && total > 0 ? Math.max(0, Math.min(1, ms / total)) : 0;
  const autoRenew = autoEligible(p) && !!p.auto_renew;
  const autoState = autoStateOf(p, autoRenew);
  let status, word, detail;
  if (!p.expires && !p.token) { status = 'idle'; word = 'Signed out'; detail = 'No credentials from this page yet'; }
  else if (p.token && autoRenew && !(endMs !== null && endMs <= 0)) { status = 'ok'; word = 'Signed in'; detail = p.renews || 'renews from the portal session'; }
  else if (ms <= 0) {
    const signedOut = p.kind === 'portal' && !p.expires;
    status = signedOut ? 'idle' : 'expired';
    word = signedOut ? 'Signed out' : 'Expired';
    detail = 'Sign in again';
  }
  else if (p.expires_estimated) { status = 'expired'; word = 'Access keys'; detail = 'these keys do not renew'; }
  else {
    status = 'ok'; word = 'Signed in';
    detail = autoEligible(p) ? 'no renewal: sign in again when it ends'
      : p.expires ? 'valid until ' + hm(p.expires) : '';
  }
  const about = p.expires_estimated ? 'about ' : '';
  const end = p.expires ? about + hm(p.expires) : '';
  let when;
  if (!p.expires) when = 'no session · sign in to start';
  else if (ms > 0) when = about + left(ms) + ' left of ' + left(total) + ' · until ' + end;
  else when = 'ended at ' + end;
  const credsText = p.expires ? (ms > 0 ? about + left(ms) + ' left of ' + left(total) + ' · until ' + end : 'ended at ' + end) : '';
  const step = signing[p.name];
  return {status: step ? 'busy' : status, word: step ? 'Signing in' : word, detail: step || detail, ms: ms, total: total, share: share, autoRenew: autoRenew,
    autoState: autoState, end: end, when: step || when, credsText: credsText, hasMeter: !!(p.expires && total > 0)};
}
function profileExpired(p, now) {
  if (!p || !p.expires) return false;
  let text = String(p.expires).trim();
  if (!/(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(text)) {
    if (/^\d{4}-\d{2}-\d{2}$/.test(text)) text += 'T00:00:00Z';
    else if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(text)) text = text.replace(' ', 'T') + 'Z';
  }
  const end = Date.parse(text);
  return Number.isFinite(end) && end <= (now === undefined ? Date.now() : now);
}
function renewalText(p) {
  const r = p.renewal || {}, wait = new Date(p.renews_at) - Date.now();
  return r.state === 'unlock' ? 'Vault unlock requested · waits until ' + hm(r.until) + ', then ' + (p.token_cached ? 'renews from the cached token' : 'no renewal: the token is not cached')
    : r.state === 'locked' ? 'Not renewed: the vault stayed locked · renews when the vault is unlocked'
    : r.state === 'failed' ? 'Failed: ' + r.error + (wait > 0 ? ' · next try at ' + hm(p.renews_at) : ' · next try within 1 min')
    : wait > 0 ? hm(p.renews_at) + ' · in ' + left(wait) : 'Now';
}
function renderRenewActivity(p) {
  const row = $('renew-row'), act = $('renew-activity'); if (!row || !act) return;
  const on = !!(p && p.token && p.auto_renew) && (renewing.has(p.name) || !!(p.renewal && p.renewal.state === 'unlock'));
  act.hidden = !on;
  if (on) row.setAttribute('aria-busy', 'true'); else row.removeAttribute('aria-busy');
  const meter = $('meter'), fill = $('meter-fill'); if (!meter || !fill) return;
  meter.classList.toggle('is-renewing', on);
  if (!p) return;
  if (on) { fill.style.width = ''; fill.style.background = ''; }
  else if (p.expires) {
    const st = stateOf(p, Date.now());
    fill.style.width = (100 * st.share) + '%';
    fill.style.background = meterColour(st.share);
  }
}

const AWS_SAML_ORIGIN = /^https:\/\/(?:[a-z0-9-]+\.)?signin\.aws\.amazon\.com$/;
const AWS_PORTAL_ORIGIN = /^https:\/\/(?:[a-z0-9-]+\.awsapps\.com|[a-z0-9-]+\.portal\.[a-z0-9-]+\.app\.aws)$/;
const BM_HREF = "javascript:(()=>{const v=document.querySelector('input[name=SAMLResponse]')?.value;" +
  "if(!v){alert('Open the AWS \"Select a role\" page, then click this bookmark');return}" +
  "if(window.opener){window.opener.postMessage({saml:v},'" + location.origin + "');window.close();return}" +
  "navigator.clipboard.writeText(v).then(()=>alert('SAML response copied - paste it in the Authentication tab, AWS bridge, under \"Paste the response instead\"'),()=>{" +
  "document.body.innerHTML='<textarea id=s style=\"width:100%;height:90vh\"></textarea>';" +
  "const t=document.getElementById('s');t.value=v;t.select()})})()";
// The portal bookmarklet. The page writes its source into a javascript: URL, which drops
// newlines, so every statement ends with a semicolon and the function holds no comment.
// It sends the portal's bearer token (cookie x-amz-sso_authn) and the SSO region: from the
// address <name>.portal.<region>.app.aws, or from the portal's own calls to
// portal.sso.<region>.amazonaws.com. With no readable cookie it watches the portal's own
// requests to portal.sso.<region>.amazonaws.com for the header x-amz-sso_bearer_token while
// it opens the Access keys dialog: it expands the account rows (a collapsed toggle whose row
// holds a 12-digit account id and no "Account ID" column header) and clicks the one visible
// "Access keys". It sends the token with the dialog's credentials; the server falls back to
// the credentials when the portal refuses the token. Both travel by postMessage or clipboard
// only: a URL would keep them in the history.
const PORTAL_BM = async function (page, re) {
  const start_url = location.origin + location.pathname;
  const token = (document.cookie.match(/(?:^|;\s*)x-amz-sso_authn=([^;]+)/) || [])[1];
  const host = location.hostname.match(/^[a-z0-9-]+\.portal\.([a-z0-9-]+)\.app\.aws$/);
  const api = performance.getEntriesByType('resource').map(e => {
    try { return new URL(e.name).hostname.match(/^portal\.sso\.([a-z0-9-]+)\.amazonaws\.com$/); } catch (x) { return null; }
  }).find(m => m);
  const region = (host || api || [])[1];
  let d;
  if (token && region) {
    d = {token: token, sso_region: region, start_url: start_url};
  } else {
    const keys = () => {
      const text = document.body.innerText || document.body.textContent || '';
      const get = k => (text.match(new RegExp(re[k], 'i')) || [])[1];
      const x = {aws_access_key_id: get('aws_access_key_id'), aws_secret_access_key: get('aws_secret_access_key'),
        aws_session_token: get('aws_session_token'), account_id: get('account_id'), start_url: start_url};
      return x.aws_access_key_id && x.aws_secret_access_key && x.aws_session_token ? x : null;
    };
    const wait = async f => {
      for (let i = 0; i < 50; i++) { const v = f(); if (v) return v; await new Promise(r => setTimeout(r, 200)); }
      return null;
    };
    const buttons = () => [...document.querySelectorAll('a,button,[role=button]')]
      .filter(e => e.offsetParent && /^Access keys\b/.test(e.textContent.trim()));
    const row = e => { while ((e = e.parentElement) && !/\d{12}/.test(e.textContent)); return e && !/Account ID/.test(e.textContent); };
    let bearer = null;
    const seen = (u, n, v) => {
      const m = String(u).match(/^https:\/\/portal\.sso\.([a-z0-9-]+)\.amazonaws\.com\//);
      if (m && v && /^x-amz-sso[_-]bearer[_-]token$/i.test(n)) bearer = {token: v, sso_region: m[1]};
    };
    const xo = XMLHttpRequest.prototype.open, xh = XMLHttpRequest.prototype.setRequestHeader, f = window.fetch;
    XMLHttpRequest.prototype.open = function (m, u) { this.__amz = u; return xo.apply(this, arguments); };
    XMLHttpRequest.prototype.setRequestHeader = function (n, v) { seen(this.__amz, n, v); return xh.apply(this, arguments); };
    window.fetch = function (i, o) {
      try { new Headers((o && o.headers) || (i instanceof Request ? i.headers : {})).forEach((v, n) => seen(i instanceof Request ? i.url : i, n, v)); } catch (x) {}
      return f.apply(this, arguments);
    };
    d = keys();
    if (!d) {
      if (!buttons().length) document.querySelectorAll('[aria-expanded=false]').forEach(e => row(e) && e.click());
      const b = await wait(() => buttons().length ? buttons() : null);
      if (b && b.length === 1) { b[0].click(); await wait(keys); }
      d = keys();
    }
    if (bearer) d = {...(d || {}), ...bearer, start_url: start_url};
    if (!d) {
      alert('No portal session and no credentials found on this page. Click this bookmark on the AWS access portal page, Accounts tab, after you sign in. With several accounts or roles, open "Access keys" on the account and role yourself, then click this bookmark again; their duration is set in AWS and they do not renew.');
      return;
    }
  }
  const to = new URL(page).origin, msg = {portal: d}, json = JSON.stringify(d);
  const tell = 'In the Authentication tab, AWS bridge, select the access portal profile and paste under "Paste the credentials instead".';
  const paste = () => navigator.clipboard.writeText(json).then(() => alert('Credentials copied. ' + tell), () => {
    const box = document.createElement('textarea');
    box.value = json;
    box.style.cssText = 'position:fixed;inset:0;z-index:2147483647;width:100%;height:100%';
    document.body.append(box);
    box.select();
    alert('Copy the selected text. ' + tell);
  });
  if (window.opener) {
    window.opener.postMessage(msg, to);
    window.close();
    return;
  }
  const w = window.open(page, 'aws-login');
  if (!w) return paste();
  const on = e => {
    if (e.source !== w || e.origin !== to || !e.data || !e.data.ready) return;
    clearTimeout(t);
    removeEventListener('message', on);
    w.postMessage(msg, to);
  };
  const t = setTimeout(() => { removeEventListener('message', on); paste(); }, 20000);
  addEventListener('message', on);
};
function pbmHref(profile) {
  const page = location.origin + location.pathname + '?view=aws&profile=' + encodeURIComponent(profile);
  return ('javascript:void(' + PORTAL_BM.toString().replace(/\n\s*/g, ' ') + ')(' +
    JSON.stringify(page) + ',' + JSON.stringify(PORTAL_RE) + ')').replace(/%/g, '%25');
}
// Portal token status icons: cached in bridge memory (chip) and synced to the vault (shield check).
function tokenIconsHtml(p) {
  if (!p || profileExpired(p)) return '';
  const cached = `<span class="al-tok-ico al-tok-cached" role="button" tabindex="0" aria-label="${CACHED_ICON_LABEL}" title="${CACHED_ICON_LABEL}"><svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.8" y="2.8" width="6.4" height="6.4" rx="1"/><rect x="4.8" y="4.8" width="2.4" height="2.4" rx=".4" fill="currentColor" stroke="none"/><path d="M4.4 1v1.8M7.6 1v1.8M4.4 9.2V11M7.6 9.2V11M1 4.4h1.8M1 7.6h1.8M9.2 4.4H11M9.2 7.6H11"/></svg></span>`;
  const vault = `<span class="al-tok-ico al-tok-vault" role="img" aria-label="Token synced to the vault" title="Token synced to the vault"><svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 1.1 10 2.5v3.1c0 2.5-1.7 4.2-4 5.3-2.3-1.1-4-2.8-4-5.3V2.5L6 1.1z"/><path d="m4.1 6 1.4 1.4 2.5-2.6"/></svg></span>`;
  const icons = (p.token_cached ? cached : '') + (p.vault_synced ? vault : '');
  return icons ? `<span class="al-tok">${icons}</span>` : '';
}
async function readCachedSecret(name) {
  let r;
  try {
    r = await authFetch('token?profile=' + encodeURIComponent(name), {headers: {'X-AWS-Bridge-Token': '1'}});
  } catch (e) { throw new Error('bridge unreachable'); }
  const j = await readJson(r);
  if (!r.ok || (j && j.error)) throw new Error((j && typeof j.error === 'string' && j.error) || 'HTTP ' + r.status);
  if (j && j.kind === 'portal-token' && typeof j.token === 'string' && j.token) return j.token;
  if (j && j.credentials && typeof j.credentials === 'object') return JSON.stringify(j.credentials);
  throw new Error('no cached secret returned');
}
async function writeSecretClipboard(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try { await navigator.clipboard.writeText(text); return; } catch (e) { throw new Error('clipboard refused'); }
  }
  const box = Object.assign(document.createElement('textarea'), {value: text});
  box.setAttribute('readonly', '');
  box.style.cssText = 'position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0';
  document.body.append(box);
  box.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (e) {}
  box.value = '';
  box.remove();
  if (!ok) throw new Error('clipboard unavailable');
}
async function copyText(text) {
  try { await writeSecretClipboard(text); return true; } catch (e) { return false; }
}
function showCopyError(name, msg) {
  showReason(bannerOf(name), 'Copy failed: ' + msg);
}
function removeCopyCue() {
  if (copyCueEl && copyCueEl.isConnected) copyCueEl.remove();
  copyCueEl = null;
}
function showCopyCue(icon, ok) {
  removeCopyCue();
  const cue = document.createElement('span');
  cue.className = 'al-copy-cue' + (ok ? '' : ' is-error');
  cue.setAttribute('role', 'status');
  cue.setAttribute('aria-live', 'polite');
  cue.dataset.state = ok ? 'ok' : 'error';
  cue.textContent = ok ? 'copied' : 'Copy failed';
  cue._icon = icon;
  document.body.appendChild(cue);
  copyCueEl = cue;
  const ir = icon.getBoundingClientRect(), w = cue.offsetWidth, h = cue.offsetHeight;
  let left, top = ir.top + (ir.height - h) / 2;
  if (icon.closest('.al-acct')) {
    left = ir.left - 5 - w;
  } else {
    const copy = $('copy-secrets'), tok = $('token-status');
    const anchor = copy && copy.isConnected ? copy : (tok && tok.isConnected ? tok : icon);
    const ar = anchor.getBoundingClientRect();
    left = ar.right + 6;
    if (left + w > window.innerWidth - 4) left = ir.left - 5 - w;
  }
  cue.style.left = Math.max(4, Math.min(left, window.innerWidth - w - 4)) + 'px';
  cue.style.top = Math.max(4, Math.min(top, window.innerHeight - h - 4)) + 'px';
}
function flashTokenIcon(icon, ok, msg) {
  if (!icon.getClientRects().length) return;  // removed or hidden while the request was open
  clearTimeout(icon._copyCue);
  icon.classList.toggle('is-copied', ok);
  icon.classList.toggle('is-copy-error', !ok);
  const label = ok ? 'Cached secret copied' : 'Copy failed' + (msg ? ': ' + msg : '');
  icon.setAttribute('aria-label', label);
  icon.setAttribute('title', label);
  showCopyCue(icon, ok);
  icon._copyCue = setTimeout(() => {
    if (copyCueEl && copyCueEl._icon === icon) removeCopyCue();
    if (!icon.isConnected) return;
    icon.classList.remove('is-copied', 'is-copy-error');
    icon.setAttribute('aria-label', CACHED_ICON_LABEL);
    icon.setAttribute('title', CACHED_ICON_LABEL);
  }, SECRET_COPY_MS);
}
async function copyCachedIcon(icon) {
  if (!icon || icon.dataset.copying === '1') return;
  const acct = icon.closest('.al-acct');
  const name = acct ? acct.dataset.profile : (current() || {}).name;
  const p = profiles.find(x => x.name === name);
  const inView = !!icon.closest('#view-account');  // read before the wait: a render can replace the icon
  if (inView) holdReasons($('error'));
  if (!p || !p.token_cached) { flashTokenIcon(icon, false, 'no cached secret'); return; }
  icon.dataset.copying = '1';
  try {
    const text = await readCachedSecret(name);
    await writeSecretClipboard(text);
    flashTokenIcon(icon, true);
  } catch (e) {
    const msg = (e && e.message) || 'copy failed';
    if (inView) showCopyError(name, msg);  // scrolls: the cue below is placed beside the icon
    flashTokenIcon(icon, false, msg);
  } finally {
    delete icon.dataset.copying;
  }
}
async function onCopySecrets() {
  const p = current(), btn = $('copy-secrets');
  if (!p || !btn || btn.disabled || !p.cache_token) return;
  holdReasons($('error'));
  clearTimeout(btn._copyCue);
  btn.disabled = true;
  btn.classList.remove('is-copied');
  btn.textContent = COPY_SECRETS_TITLE;
  btn.title = COPY_SECRETS_TITLE;
  btn.setAttribute('aria-label', COPY_SECRETS_TITLE);
  try {
    const text = await readCachedSecret(p.name);
    await writeSecretClipboard(text);
    btn.classList.add('is-copied');
    btn.textContent = 'copied';
    btn.title = 'copied';
    btn.setAttribute('aria-label', 'copied');
    btn._copyCue = setTimeout(() => {
      if (!btn.isConnected) return;
      btn.classList.remove('is-copied');
      btn.textContent = COPY_SECRETS_TITLE;
      btn.title = COPY_SECRETS_TITLE;
      btn.setAttribute('aria-label', COPY_SECRETS_TITLE);
    }, SECRET_COPY_MS);
  } catch (e) {
    const msg = (e && e.message) || 'copy failed';
    btn.title = 'Copy failed: ' + msg;
    showCopyError(p.name, msg);
  } finally {
    if (btn.isConnected) btn.disabled = false;
  }
}
const AUTO_LABEL = {'on': 'Auto-renew on', 'off': 'Auto-renew off', 'not-started': 'Auto-renew not started',
  'broken': 'Auto-renew broken', 'failed': 'Auto-renew failed'};
function autoIconState(p, state) {
  return state === 'on' && p && p.renewal && p.renewal.state === 'failed' ? 'failed' : state;
}
function autoIconHtml(p, state) {
  if (!state) return '';
  const shown = autoIconState(p, state);
  const label = AUTO_LABEL[shown];
  return `<span class="al-auto ${shown}" role="img" aria-label="${label}" title="${label}"><svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1.5 6a4.5 4.5 0 0 1 4.5-4.5 4.875 4.875 0 0 1 3.37 1.37L10.5 4"/><path d="M10.5 1.5V4H8"/><path d="M10.5 6a4.5 4.5 0 0 1-4.5 4.5 4.875 4.875 0 0 1-3.37-1.37L1.5 8"/><path d="M4 8H1.5v2.5"/></svg></span>`;
}
function renderSidebar() {  // an open colour menu and its reason stay while its group exists; the user's click or focus elsewhere closes it
  if (colourMenu && !groups().some(g => g.key === colourMenu.key)) closeColourMenu();
  const n = grouped().length;
  const count = $('aws-count'); if (count) count.textContent = n ? String(n) : '';
  const wrap = $('groups');
  if (!wrap) return;
  const showGroups = currentView === 'aws';
  if (!showGroups) closeColourMenu();
  wrap.hidden = !showGroups;
  wrap.innerHTML = '';
  if (showGroups) {
    const now = Date.now();
    for (const g of groups()) {
      const section = document.createElement('section');
      section.className = 'al-group'; section.dataset.group = g.key;
      const colour = groupColour(g.key);
      if (colour) section.dataset.colour = colour;
      let html = `<div class="al-group-head" tabindex="0" role="button" aria-haspopup="menu" title="Right-click or press Enter, Space, ContextMenu or Shift+F10 to change the group colour"><span>${esc(g.label)}</span><span class="al-group-kind">${esc(g.kind)}</span></div>`;
      for (const p of g.profiles) {
        const st = stateOf(p, now), m = methodOf(p);
        const tok = tokenIconsHtml(p), autoHtml = autoIconHtml(p, st.autoState);
        const footRight = tok || autoHtml ? `<span class="al-foot-r">${tok}${autoHtml}</span>` : '';
        html += `<div class="al-acct-wrap"><button class="al-acct" type="button" data-profile="${esc(p.name)}" data-status="${st.status}">` +
          `<span class="al-acct-top"><span class="al-acct-name">${esc(p.name)}</span><span class="al-gist" data-status="${st.status}"><span class="al-gist-dot"></span>${esc(st.word)}</span></span>` +
          `<span class="al-acct-meter">` +
          (st.hasMeter ? `<span class="al-mini-meter"><span class="al-mini-fill" style="width:${Math.round(st.share * 100)}%;background:${meterColour(st.share)}"></span></span>` : '') +
          `<span class="al-acct-when">${esc(st.when)}</span></span>` +
          `<span class="al-acct-foot"><span>${esc(m.short)}</span>${footRight}</span>` +
          `</button></div>`;
      }
      section.innerHTML = html;
      wrap.appendChild(section);
    }
  }
  markSelected();
  updateChooser();
}
function markSelected() {
  document.querySelectorAll('.al-acct').forEach(b => b.classList.toggle('is-selected', currentView === 'aws' && !configOpen && b.dataset.profile === selected));
  for (const name of ['aws', 'saml', 'oauth']) {
    const row = $('nav-' + name);
    if (!row) continue;
    const on = currentView === name;
    row.classList.toggle('is-selected', on);
    if (on) row.setAttribute('aria-current', 'page'); else row.removeAttribute('aria-current');
  }
  const cfg = $('nav-config');
  if (cfg) cfg.classList.toggle('is-selected', configOpen && currentView === 'aws');
}
function fitTiles() {
  const tiles = [...document.querySelectorAll('.al-tiles .al-tile')];
  if (!tiles.length) return;
  const labels = tiles.map(t => t.querySelector('.al-tile-k'));
  const values = tiles.map(t => t.querySelector('.al-tile-v'));
  if (labels.some(k => !k) || values.some(v => !v)) return;
  const inner = tiles.map(t => {
    const cs = getComputedStyle(t);
    return t.getBoundingClientRect().width - parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth) - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
  });
  if (inner.some(w => w <= 0)) return;  // dashboard hidden or not laid out
  let label = 7;
  for (let s = 11; s >= 7; s -= 0.25) {
    labels.forEach(k => { k.style.fontSize = s + 'px'; });
    const fits = labels.every(k => {
      const range = document.createRange();
      range.selectNodeContents(k);
      return range.getBoundingClientRect().width <= k.getBoundingClientRect().width;
    });
    if (fits) { label = s; break; }
  }
  labels.forEach(k => { k.style.fontSize = label + 'px'; });
  const value = Math.max(22, Math.min(28, 0.25 * Math.min(...inner)));
  values.forEach(v => { v.style.fontSize = value.toFixed(2) + 'px'; });
}
function renderDashboard() {
  const now = Date.now();
  const gs = groups(), ps = grouped();
  const head = `<div class="al-view-head"><div><div class="al-view-title">Dashboard</div><div class="al-view-sub">${ps.length} authenticable ${ps.length === 1 ? 'profile' : 'profiles'} in ${gs.length} ${gs.length === 1 ? 'group' : 'groups'}</div></div><span class="al-view-meta">${updatedAt ? 'updated ' + hm(updatedAt) : ''}</span></div>`;
  if (!ps.length) {
    const [title, hint] = loadFailed ? ['Profiles could not be loaded', esc(loadFailed)]
      : profiles.length ? ['No configured profiles', 'Open CONFIG in the footer and set a group.']
      : ['No profiles yet', 'Open CONFIG in the footer to add a profile.'];
    $('view-dashboard').innerHTML = head +
      `<div class="al-dash"><div class="al-card" id="dash-empty"><div class="al-card-body"><div class="al-dash-empty">${title}</div><p class="al-dash-hint">${hint}</p></div></div></div>`;
    return;
  }
  const items = ps.map(p => ({p: p, st: stateOf(p, now)}));
  const signed = items.filter(x => x.st.word === 'Signed in');
  const need = items.length - signed.length;
  const autoOn = items.filter(x => x.st.autoState === 'on').length;
  const autoBroken = items.filter(x => x.st.autoState === 'broken').length;
  const attention = items.filter(x => x.st.word !== 'Signed in');
  const upcoming = signed.map(x => {
    const p = x.p;
    const ev = p.token && p.renews_at ? new Date(p.renews_at) : p.expires ? new Date(p.expires) : null;
    if (!ev || ev - now <= 0) return null;
    const text = p.token && p.renews_at ? 'renews ' + hm(p.renews_at) + ' · in ' + left(ev - now)
      : 'ends ' + hm(p.expires) + ' · in ' + left(ev - now);
    return {p: p, ev: ev - now, text: text};
  }).filter(Boolean).sort((a, b) => a.ev - b.ev);
  const attentionRows = attention.map(x => {
    const p = x.p, st = x.st;
    const when = !p.expires ? 'no session' : st.ms <= 0 ? 'ended ' + hm(p.expires) : 'until ' + st.end;
    return `<button class="al-dash-row" type="button" data-pick="${esc(p.name)}"><span class="al-gist" data-status="${st.status}"><span class="al-gist-dot"></span>${esc(st.word)}</span><span class="al-dash-name">${esc(p.name)}</span><span class="al-dash-when">${esc(when)}</span></button>`;
  }).join('') || '<div class="al-dash-empty">All profiles with a group are signed in.</div>';
  const bare = profiles.length - ps.length;
  const bareLine = bare ? `<p class="al-dash-hint">${bare} ${bare === 1 ? 'profile' : 'profiles'} without a group - set it in CONFIG.</p>` : '';
  const upcomingRows = upcoming.map(x => `<button class="al-dash-row" type="button" data-pick="${esc(x.p.name)}"><span class="al-dash-name">${esc(x.p.name)}</span><span class="al-dash-when">${esc(x.text)}</span></button>`).join('') || '<div class="al-dash-empty">No upcoming renewals or expiries.</div>';
  const groupRows = gs.map(g => {
    const counts = {};
    let groupAuto = 0;
    for (const p of g.profiles) { const st = stateOf(p, now); counts[st.word] = (counts[st.word] || 0) + 1; if (st.autoState === 'on') groupAuto++; }
    const parts = [];
    for (const w of ['Signed in', 'Expired', 'Signed out', 'Access keys']) if (counts[w]) parts.push(counts[w] + ' ' + w.toLowerCase());
    let stat = parts.join(' · ');
    if (groupAuto === g.profiles.length && parts.length === 1 && counts['Signed in'] === g.profiles.length) stat += ' · auto-renew on';
    return `<div class="al-grow" data-group="${esc(g.key)}"${colourAttr(g.key)}><span class="al-gswatch"></span><span class="al-gname">${esc(g.label)}</span><span class="al-gmeta">${esc(g.kind)} · ${g.profiles.length} ${g.profiles.length === 1 ? 'profile' : 'profiles'}</span><span class="al-gstat">${esc(stat)}</span></div>`;
  }).join('');
  $('view-dashboard').innerHTML = head +
    `<div class="al-dash">` +
      `<div class="al-tiles">` +
        `<div class="al-tile"><span class="al-tile-k">Profiles</span><span class="al-tile-v" id="tile-profiles">${ps.length}</span></div>` +
        `<div class="al-tile"><span class="al-tile-k">Signed in</span><span class="al-tile-v ok" id="tile-signed">${signed.length}</span></div>` +
        `<div class="al-tile"><span class="al-tile-k">Need sign in</span><span class="al-tile-v${need > 0 ? ' warn' : ''}" id="tile-need">${need}</span></div>` +
        `<div class="al-tile"><span class="al-tile-k">Auto-renew on</span><span class="al-tile-v" id="tile-auto">${autoOn}</span></div>` +
        `<div class="al-tile"><span class="al-tile-k">Auto-renew Err</span><span class="al-tile-v${autoBroken > 0 ? ' warn' : ''}" id="tile-auto-broken">${autoBroken}</span></div>` +
      `</div>` +
      `<div class="al-cols">` +
        `<div class="al-card" id="dash-attention"><div class="al-card-head">Needs attention</div><div class="al-card-body">${attentionRows}${bareLine}</div></div>` +
        `<div class="al-card" id="dash-upcoming"><div class="al-card-head">Upcoming</div><div class="al-card-body">${upcomingRows}</div></div>` +
      `</div>` +
      `<div class="al-card" id="dash-groups"><div class="al-card-head">Groups</div><div class="al-card-body">${groupRows}</div></div>` +
      `<p class="al-dash-hint">Select an account in the list to sign in, copy its bookmarklet, or see its full status.</p>` +
    `</div>`;
  fitTiles();
}
function otherSteps(p, key, hidden) {
  const h = hidden ? ' hidden' : '';
  if (key === 'saml-azlogin') return `<ol class="al-steps" id="steps-other"${h}>` +
    `<li><span>Run <b>azlogin ${esc(p.name)}</b> in a terminal.</span></li>` +
    `<li><span>Unlock the vault if asked, then approve the phone MFA prompt.</span></li>` +
    `<li><span>azlogin saves the session to the vault; the session above turns <b>Signed in</b>.</span></li></ol>`;
  if (key === 'static-vault') return `<ol class="al-steps" id="steps-other"${h}>` +
    `<li><span>Unlock the passkey vault when asked.</span></li></ol>`;
  return `<ol class="al-steps" id="steps-other"${h}></ol>`;
}
function renderMaster() {
  const p = current(); if (!p) return;
  const methodKey = methodKeyOf(p), mk = METHODS[methodKey];
  const stepsSamlHidden = methodKey !== 'saml-passkey';
  const stepsPortalHidden = methodKey !== 'portal-token';
  const stepsOtherHidden = methodKey === 'saml-passkey' || methodKey === 'portal-token';
  const usesPaste = methodKey === 'saml-passkey' || methodKey === 'portal-token';
  const pasteTitle = methodKey === 'portal-token' ? 'Paste the credentials instead' : 'Paste the response instead';
  const pastePh = methodKey === 'portal-token' ? 'Text the bookmark copied, or Access keys text in any form' : 'SAMLResponse';
  const pasteBtn = methodKey === 'portal-token' ? 'Use pasted credentials' : 'Use pasted response';
  const kept = [$('error'), $('go-link-row')];  // a render keeps the banner node and its sign-in link; clearBanners() empties them
  $('view-account').innerHTML =
    `<div class="al-view-head"><div><div class="al-view-title al-acct-title">${esc(p.name)}</div><div class="al-view-sub">${esc(groupLabel(groupKey(p)))} · ${esc(kindLabel(p))}</div></div></div>` +
    `<div class="al-band">Profile</div><div class="al-body">` +
      `<div class="al-row"><span class="al-label">Account</span><span class="al-value"><span class="al-tag" id="account">${esc(p.account || '-')}</span></span></div>` +
      `<div class="al-row"><span class="al-label">Role</span><span class="al-value" id="role">${esc(p.role || '-')}</span></div>` +
      `<div class="al-row"><span class="al-label">Region</span><span class="al-value"><span class="al-tag" id="region">${esc(p.region || '-')}</span></span></div>` +
    `</div>` +
    `<div class="al-band">Authentication method</div><div class="al-body">` +
      `<div class="al-row"><span class="al-label">Best method</span><span class="al-value" id="best-method" data-method="${esc(methodKey)}">${esc(mk.label)}</span></div>` +
      `<div class="al-row"><span class="al-label">Fallback</span><span class="al-value al-sub" id="fallback">${esc(mk.fallback)}` +
        `<details id="paste-details"${usesPaste ? '' : ' hidden'}><summary id="paste-title">${esc(pasteTitle)}</summary><div class="al-paste"><textarea id="paste" placeholder="${esc(pastePh)}" aria-label="Pasted text"></textarea><div class="al-actions"><button id="send" type="button">${esc(pasteBtn)}</button></div></div></details></span></div>` +
      `<div class="al-note">${esc(mk.why)}</div>` +
    `</div>` +
    `<div class="al-band">Session</div><div class="al-body" role="status">` +
      `<div class="al-row"><span class="al-label">Session</span><span class="al-value al-line"><span class="al-badge" id="badge" data-status="idle">Signed out</span><span class="al-detail" id="detail"></span></span><button class="al-btn accept al-go" id="go" type="button">Sign in</button></div>` +
      `<div class="al-row" id="go-link-row" hidden><span class="al-label">Sign-in page</span><span class="al-value"><a class="al-go-link" id="go-link" target="_blank" rel="opener">Open sign-in page</a></span></div>` +
      `<div class="al-row" id="creds-row" hidden><span class="al-label">Credentials</span><span class="al-value al-line"><span class="al-meter" role="img" id="meter"><span class="al-meter-fill" id="meter-fill"></span></span><span id="creds-text"></span></span></div>` +
      `<div class="al-row" id="renew-row" hidden><span class="al-label">Renewal</span><span class="al-value al-line" id="renew-cell"><span class="al-renew-act" id="renew-activity" role="status" aria-live="polite" hidden><span class="al-renew-text">Renewing...</span></span><span id="renew"></span><button id="renew-now" type="button" title="renew now" aria-label="renew now">renew now</button></span></div>` +
      `<div class="al-row" id="token-status-row" hidden><span class="al-label">Token</span><span class="al-value al-line"><button class="jp-switch" id="cache" type="button" role="switch" aria-checked="false" aria-label="Token cache for this profile" title="Keeps this profile's credentials cached in bridge memory while the vault is locked"><div class="jp-switch-track" aria-hidden="true"></div></button><span class="al-sub" id="cache-state"></span><span id="token-status"></span></span></div>` +
      `<div class="al-row" id="lasting-row" hidden><span class="al-label">Auto-renew</span><span class="al-value al-line"><button class="jp-switch" id="lasting" type="button" role="switch" aria-checked="false" aria-label="Auto-renew for this profile" title="Auto-renew for this profile: keeps renewing after the portal session ends"><div class="jp-switch-track" aria-hidden="true"></div></button><span class="al-sub" id="lasting-state"></span></span></div>` +
      `<div class="al-approve" id="lasting-card" hidden><div class="al-approve-head"><span class="al-approve-instr">On the AWS page, confirm this code matches the one given to you:</span><span class="al-approve-expiry" id="lasting-expiry" aria-live="polite"></span></div><div class="al-approve-main"><div class="al-approve-code" id="lasting-code" aria-label="Approval code"></div><div class="al-approve-actions"><button id="lasting-copy" type="button" aria-label="Copy approval code">Copy</button><a id="lasting-open" href="#" target="_blank" rel="noopener" title="open approval page" aria-label="open approval page">open approval page</a><button id="lasting-cancel" type="button">Cancel</button></div></div></div>` +
      `<div class="al-banner" id="error" role="alert" hidden></div>` +
    `</div>` +
    `<div class="al-band">How to sign in</div><div class="al-body">` +
      `<ol class="al-steps" id="steps-saml"${stepsSamlHidden ? ' hidden' : ''}>` +
        `<li><span>Click <b>Sign in</b>; use your passkey on the Azure tab.</span></li>` +
        `<li><span>On the AWS page <b>Select a role</b>, click the bookmark.<br><span class="al-bm"><a class="al-chip" id="bm" title="Drag to the bookmarks bar">AWS SAML to lab</a><button class="al-copy" type="button" data-copy="bm" aria-label="Copy the bookmarklet">Copy</button></span><div class="al-hint">Drag to the bookmarks bar once, or copy it into a new bookmark.</div></span></li>` +
      `</ol>` +
      `<ol class="al-steps" id="steps-portal"${stepsPortalHidden ? ' hidden' : ''}>` +
        `<li><span id="open-signin">Click <b>Sign in</b>, then sign in on the portal tab.</span><span id="open-portal">Sign in on the AWS access portal in this browser.</span></li>` +
        `<li><span>On the portal page, click the bookmark.<br><span class="al-bm"><a class="al-chip" id="pbm" title="Drag to the bookmarks bar">AWS portal to lab</a><button class="al-copy" type="button" data-copy="pbm" aria-label="Copy the bookmarklet">Copy</button></span><div class="al-hint">Drag to the bookmarks bar once, or copy it into a new bookmark.</div></span></li>` +
        `<li><span>No portal session: the bookmark sends <b>Access keys</b>.</span></li>` +
      `</ol>` +
      otherSteps(p, methodKey, stepsOtherHidden) +
    `</div>`;
  const bm = $('bm'), pbm = $('pbm');
  if (bm) bm.href = BM_HREF;
  if (pbm) pbm.href = pbmHref(p.name);
  const paste = $('paste');
  if (paste) { paste.value = pasteDraft; paste.oninput = () => { pasteDraft = paste.value; }; }
  for (const k of kept) if (k) $(k.id).replaceWith(k);
  renderSession();
}
function lastingStateText(p, dev) {
  return dev ? 'Waiting for approval'
    : p.refresh_token ? 'On - renews without signing in again'
    : autoStateOf(p, !!p.auto_renew) === 'not-started'
      ? 'Not started - approve Auto-renew to keep renewing after the portal session ends'
    : 'Off - renewal ends when the portal session ends';
}
function fmtCountdown(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
}
function renderLastingCard(name) {
  const card = $('lasting-card'); if (!card) return;
  const d = name ? DEVICE[name] : null;
  card.hidden = !d;
  if (!d) return;
  $('lasting-code').textContent = d.user_code || '';
  const open = $('lasting-open');
  if (open) open.href = d.url || '#';
  tickLasting();
}
function renderSession() {
  const p = current(); if (!p) return;
  const badge = $('badge'); if (!badge) return;
  const st = stateOf(p, Date.now());
  badge.dataset.status = st.status; badge.textContent = st.word;
  $('detail').textContent = st.detail || '';
  $('creds-row').hidden = !p.expires;
  if (p.expires) {
    $('meter-fill').style.width = (100 * st.share) + '%';
    $('meter-fill').style.background = meterColour(st.share);
    $('creds-text').textContent = st.credsText;
    $('meter').setAttribute('aria-label', st.credsText);
  }
  $('renew-row').hidden = !p.token;
  const renewNow = $('renew-now');
  if (renewNow) { renewNow.hidden = !p.token || !p.auto_renew; renewNow.disabled = renewing.has(p.name); }
  if (p.token) $('renew').textContent = p.auto_renew ? renewalText(p) : (p.kind === 'portal' ? 'Off - turn Auto-renew on to renew' : 'Not available for this method');
  renderRenewActivity(p);
  $('token-status-row').hidden = false;
  $('token-status').innerHTML = tokenIconsHtml(p) || '<span class="al-sub">not stored</span>';
  let copySecrets = $('copy-secrets');
  if (p.cache_token && !profileExpired(p)) {
    if (!copySecrets) {
      copySecrets = document.createElement('button');
      copySecrets.id = 'copy-secrets';
      copySecrets.type = 'button';
      copySecrets.textContent = COPY_SECRETS_TITLE;
      copySecrets.title = COPY_SECRETS_TITLE;
      copySecrets.setAttribute('aria-label', COPY_SECRETS_TITLE);
      $('token-status').after(copySecrets);
    }
  } else if (copySecrets) {
    copySecrets.remove();
  }
  $('cache').setAttribute('aria-checked', String(!!p.cache_token));
  $('cache-state').textContent = !p.cache_token
    ? (p.kind === 'portal' ? 'Off · nothing kept in bridge memory; renewal needs the vault unlocked'
                           : 'Off · nothing kept in bridge memory')
    : p.token_cached ? 'On · cached and kept across bridge restarts'
    : p.kind === 'static' ? 'On · cached at the next vault unlock' : 'On · cached at the next sign-in or vault unlock';
  const lr = $('lasting-row');
  if (lr) lr.hidden = p.kind !== 'portal';
  const dev = p.kind === 'portal' ? DEVICE[p.name] : null;
  if (p.kind === 'portal') {
    const sw = $('lasting'), ls = $('lasting-state');
    if (sw) sw.setAttribute('aria-checked', String(!!p.refresh_token));
    if (ls) ls.textContent = lastingStateText(p, dev);
  }
  renderLastingCard(p.kind === 'portal' ? p.name : null);
  const openIn = $('open-signin'), openPortal = $('open-portal');
  if (openIn) openIn.hidden = !p.setup_link;
  if (openPortal) openPortal.hidden = !!p.setup_link;
  $('go').hidden = !p.setup_link;
}
function autoControlHtml(p, on) {
  const state = autoStateOf(p, on);
  const text = state === 'not-started' ? 'not started' : state;
  return `<label class="al-cfg-flabel" for="cfg-auto-${esc(p.name)}">Auto-renew</label>` +
    `<span class="al-cfg-auto"><button class="jp-switch" id="cfg-auto-${esc(p.name)}" type="button" role="switch" aria-checked="${on}" aria-label="Auto-renew for ${esc(p.name)}" title="Renews portal-token profiles from the stored portal token while the portal session lasts"><div class="jp-switch-track" aria-hidden="true"></div></button><span class="al-cfg-auto-text${state === 'off' ? '' : ' ' + state}">${text}</span></span>`;
}
function addLabelRow(label, forId, helpKey) {
  if (!helpKey) return `<div class="al-add-label"><label for="${esc(forId)}">${esc(label)}</label></div>`;
  const text = esc('help: where to get ' + label);
  return `<div class="al-add-label"><label for="${esc(forId)}">${esc(label)}</label>` +
    `<button class="al-help-link" type="button" data-help="${esc(helpKey)}" title="${text}" aria-label="${text}">help</button></div>`;
}
function addField(label, id, title, placeholder, helpKey) {
  return addLabelRow(label, id, helpKey) +
    `<input class="al-input" id="${id}" type="text" placeholder="${esc(placeholder || '')}" aria-label="${esc(label)}" title="${esc(title)}">`;
}
function addRegionCombo(id, title) {
  return addLabelRow('Region', id) +
    textComboHtml('region', REGION_PLACEHOLDER, id, id + '-list', 'Region', title, '', 'al-input');
}
function addFieldsHtml(method) {
  const f = addField;
  if (method === 'portal-token') return [
    f('Portal account id', 'cfg-add-portal-account', '12-digit AWS account id of the access portal role', '123456789012', 'portal-account'),
    f('Portal role name', 'cfg-add-portal-role', 'IAM Identity Center permission set name without the AWSReservedSSO_ prefix', 'AWSAdministratorAccess', 'portal-role'),
    f('Portal start URL', 'cfg-add-portal-start', 'Access portal start URL, https://<id>.awsapps.com/start/', 'https://d-xxxxxxxxxx.awsapps.com/start/', 'portal-start'),
    addRegionCombo('cfg-add-portal-region', 'AWS region for the profile, for example eu-central-1'),
  ].join('');
  if (method === 'static-vault') return [
    f('Vault service', 'cfg-add-static-service', 'Vault entry name for aws-credential-vault; optional, defaults to the profile name', 'profile name', 'static-service'),
    addRegionCombo('cfg-add-static-region', 'AWS region for the profile; optional for static keys'),
  ].join('');
  return [
    f('Azure tenant id', 'cfg-add-azure-tenant', 'Azure AD tenant id (GUID) for the SAML sign-in', 'tenant GUID', 'azure-tenant'),
    f('Azure app id URI', 'cfg-add-azure-app', 'Azure SAML application identifier URI of the federated app', 'api://app', 'azure-app'),
    f('Azure username', 'cfg-add-azure-user', 'Azure account username for azlogin password plus MFA', 'user@example.com'),
    f('Azure vault service', 'cfg-add-azure-vault', 'Vault entry holding the Azure password used by azlogin', 'azure/username', 'azure-vault'),
    f('Default role ARN', 'cfg-add-azure-role', 'AWS IAM role ARN assumed after the SAML sign-in', 'role ARN', 'azure-role'),
    addRegionCombo('cfg-add-saml-region', 'AWS region for the profile, for example eu-north-1'),
  ].join('');
}
function addFieldIds(method) {
  if (method === 'portal-token') return {region: 'cfg-add-portal-region', portal_account_id: 'cfg-add-portal-account',
    portal_role_name: 'cfg-add-portal-role', portal_start_url: 'cfg-add-portal-start'};
  if (method === 'static-vault') return {region: 'cfg-add-static-region', vault_service: 'cfg-add-static-service'};
  return {region: 'cfg-add-saml-region', azure_tenant_id: 'cfg-add-azure-tenant', azure_app_id_uri: 'cfg-add-azure-app',
    [USER_KEY]: 'cfg-add-azure-user', azure_vault_service: 'cfg-add-azure-vault', azure_default_role_arn: 'cfg-add-azure-role'};
}
function candidateFor(value) {
  const name = String(value || '').trim();
  return name ? candidates.find(c => c.name === name) || null : null;
}
function addPrefill(c, method) {
  const map = {region: c.region, azure_tenant_id: c.azure_tenant_id, azure_app_id_uri: c.azure_app_id_uri,
    azure_vault_service: c.azure_vault_service, azure_default_role_arn: c.azure_default_role_arn,
    portal_account_id: c.portal_account_id || c.sso_account_id, portal_role_name: c.portal_role_name || c.sso_role_name,
    portal_start_url: c.portal_start_url || c.sso_start_url, vault_service: c.vault_service || c.name};
  map[USER_KEY] = c[USER_KEY];
  const out = {};
  for (const [k, id] of Object.entries(addFieldIds(method))) {
    const v = map[k];
    out[id] = v == null ? '' : String(v);
  }
  return out;
}
function renderAddFields(c) {
  const host = $('cfg-add-fields'); if (!host) return;
  host.innerHTML = addFieldsHtml(addMethod);
  if (!c) return;
  for (const [id, v] of Object.entries(addPrefill(c, addMethod))) {
    const el = $(id);
    if (el) el.value = v;
  }
}
async function loadVaultCategories() {  // a locked or failing vault leaves the names stored for the profiles
  let names = [];
  try { names = (await (await authFetch('vault-categories', {cache: 'no-store'})).json()).categories; } catch (e) {}
  vaultCategories = Array.isArray(names) ? names : [];
  refreshCombos();
}
async function loadCandidates() {  // returns the reason when the list did not load
  loadVaultCategories();
  let why = '';
  try {
    const r = await authFetch('config-candidates', {cache: 'no-store'});
    const j = await readJson(r);
    why = j.error || '';
    candidates = Array.isArray(j.profiles) ? j.profiles : [];
  } catch (e) { candidates = []; why = String(e); }
  refreshCombos();
  return why;
}
function showCandidatesError(why) {
  if (why) showReason($('cfg-error'), why);
}
function prefillAddFromCandidate() {
  const c = candidateFor((($('cfg-add-profile') || {}).value));
  if (!c) return;
  const ctl = $('cfg-add-method');
  if (c.method_hint && METHODS[c.method_hint]) { addMethod = c.method_hint; setMethodValue(ctl, addMethod); }
  else if (ctl) addMethod = methodValue(ctl);
  renderAddFields(c);
}
function setAddModal(open) {
  addOpen = open;
  if (!open) { helpOpen = false; helpTrigger = null; const hl = $('cfg-add-help-layer'); if (hl) hl.hidden = true; }
  const layer = $('cfg-add-layer'), form = $('cfg-add'), btn = $('cfg-add-toggle');
  if (layer) layer.hidden = !open;
  if (form) form.hidden = !open;
  if (btn) btn.setAttribute('aria-expanded', String(open));
  document.body.classList.toggle('al-modal-open', addOpen || helpOpen);
}
function clearAddError() {
  const err = $('cfg-add-error');
  if (err) { err.held = []; setReasons(err, []); }
}
function resetAddForm() {
  for (const id of ['cfg-add-profile', 'cfg-add-group', 'cfg-add-category']) { const el = $(id); if (el) el.value = ''; }
  addMethod = 'saml-passkey';
  setMethodValue($('cfg-add-method'), addMethod);
  renderAddFields(null);
  clearAddError();
  closeAllCombos();
}
function closeAddModal() {
  setAddModal(false);
  resetAddForm();
  const btn = $('cfg-add-toggle');
  if (btn) btn.focus();
}
function openHelpDialog(key, trigger) {
  const layer = $('cfg-add-help-layer'), dialog = $('cfg-add-help-dialog');
  if (!layer || !dialog) return;
  closeAllCombos();
  helpTrigger = trigger || null;
  helpOpen = true;
  layer.hidden = false;
  document.body.classList.add('al-modal-open');
  const body = layer.querySelector('.al-cfg-help-body');
  if (body) {
    for (const el of body.querySelectorAll('.is-target')) el.classList.remove('is-target');
    const entry = key ? body.querySelector('[data-help-entry="' + key + '"]') : null;
    if (entry) {
      entry.classList.add('is-target');
      entry.scrollIntoView({block: 'center'});
      entry.focus({preventScroll: true});
      return;
    }
  }
  dialog.focus();
}
function closeHelpDialog() {
  helpOpen = false;
  const layer = $('cfg-add-help-layer');
  if (layer) layer.hidden = true;
  document.body.classList.toggle('al-modal-open', addOpen);
  const trigger = helpTrigger;
  helpTrigger = null;
  if (trigger && trigger.isConnected && trigger.getClientRects().length) { trigger.focus(); return; }
  const dialog = $('cfg-add');
  if (dialog && addOpen) dialog.focus();
}
function comboListOpen() {
  return [...document.querySelectorAll('.al-combo-list')].some(l => !l.hidden && l.getClientRects().length > 0);
}
function focusableIn(dialog) {
  return [...dialog.querySelectorAll('button,input,select,textarea,a[href],[tabindex]')].filter(el =>
    !el.disabled && el.tabIndex >= 0 && !el.closest('[hidden]') && el.getClientRects().length > 0);
}
function trapFocus(dialog, e) {
  if (!dialog) return;
  const items = focusableIn(dialog);
  if (!items.length) { e.preventDefault(); return; }
  const active = document.activeElement;
  if (!items.includes(active)) { e.preventDefault(); items[e.shiftKey ? items.length - 1 : 0].focus(); return; }
  if (e.shiftKey && active === items[0]) { e.preventDefault(); items[items.length - 1].focus(); }
  else if (!e.shiftKey && active === items[items.length - 1]) { e.preventDefault(); items[0].focus(); }
}
async function toggleAddConfig() {
  const btn = $('cfg-add-toggle'), form = $('cfg-add'); if (!btn || !form) return;
  if (addOpen) { closeAddModal(); return; }
  clearBanners(true);
  clearAddError();
  setAddModal(true);
  closeAllCombos();
  const profile = $('cfg-add-profile');
  if (profile) {
    suppressComboFocus = true;
    try { profile.focus(); } finally { suppressComboFocus = false; }
  }
  const why = await loadCandidates();
  if (addOpen && why) showReason($('cfg-add-error'), why);
}
function addPayload() {
  const method = methodValue($('cfg-add-method'));
  const payload = {profile: (($('cfg-add-profile') || {}).value) || '', method, setup_link: '', auto_renew: method === 'portal-token',
    group: ((($('cfg-add-group') || {}).value) || '').trim(),
    vault_category: ((($('cfg-add-category') || {}).value) || '').trim(),
    region: '', azure_tenant_id: '', azure_app_id_uri: '', [USER_KEY]: '', azure_vault_service: '',
    azure_default_role_arn: '',
    portal_account_id: '', portal_role_name: '', portal_start_url: '', vault_service: ''};
  for (const [k, id] of Object.entries(addFieldIds(method))) payload[k] = ((($(id) || {}).value) || '').trim();
  return payload;
}
async function onAddConfig(btn) {
  const err = $('cfg-add-error');
  holdReasons(err);
  btn.disabled = true;
  const payload = addPayload(), name = payload.profile.trim();
  let added = false;
  try {
    const {j} = await postJson('configure', payload);
    if (j.error) {
      showReason(err, 'Configuration not added: ' + j.error, false, name);
      return;
    }
    added = true;
    await loadProfiles();
    const why = await loadCandidates();
    setAddModal(false);
    resetAddForm();
    renderAll();
    const toggle = $('cfg-add-toggle'); if (toggle) toggle.focus();
    showCandidatesError(why);
  } catch (e) {
    showReason(err, (added ? 'Configuration added; the list could not be reloaded: ' : 'Configuration not added: ') + e, added, name);
  } finally { if (btn.isConnected) btn.disabled = false; if (err) err.scrollIntoView({block: 'nearest'}); }
}
const ADD_HELP_HTML = `
<p>All fields are non-secret except the Azure password, which stays in the vault. An existing profile's values are in <code>~/.aws/config</code>; picking an existing profile name in the form prefills them.</p>
<h3>Common fields</h3>
<ul>
<li id="help-profile" data-help-entry="profile" tabindex="-1"><b>Profile name</b>: a name you choose for the AWS profile; it becomes the <code>[profile &lt;name&gt;]</code> section in <code>~/.aws/config</code>. Example <code>acme-dev-readonly</code>.</li>
<li id="help-method" data-help-entry="method" tabindex="-1"><b>Authentication method</b>: the sign-in method for the profile: Azure SAML passkey (bridge) signs in to Azure SAML with a passkey in the browser through the bridge; Azure SAML password + MFA (azlogin) runs <code>azlogin</code> in headless Chrome with the Azure password from the vault and phone MFA; Access portal token (bridge) signs in through the IAM Identity Center access portal and keeps the portal token; Static key vault reads static access keys from the vault. Example <code>Azure SAML</code>.</li>
<li id="help-group" data-help-entry="group" tabindex="-1"><b>Group</b>: sidebar group; pick an existing group or type a new one. Example <code>Acme</code>.</li>
<li id="help-category" data-help-entry="category" tabindex="-1"><b>Vault category</b>: vault category for the profile's stored session entries; pick one from the vault or type one. Example <code>Work/Acme</code>.</li>
</ul>
<h3>Azure SAML fields</h3>
<ul>
<li id="help-azure-tenant" data-help-entry="azure-tenant" tabindex="-1"><b>Azure tenant id</b>: Microsoft Entra admin center or Azure portal → Microsoft Entra ID → Overview → Tenant ID (Directory ID); also <code>aws configure get azure_tenant_id --profile &lt;existing&gt;</code> from an existing SAML profile in <code>~/.aws/config</code>. Example <code>11111111-2222-3333-4444-555555555555</code>.</li>
<li id="help-azure-app" data-help-entry="azure-app" tabindex="-1"><b>Azure app id URI</b>: Azure portal → Microsoft Entra ID → Enterprise applications → the AWS SAML application → Single sign-on → Basic SAML Configuration → Identifier (Entity ID) or the app registration Application ID URI; also <code>aws configure get azure_app_id_uri --profile &lt;existing&gt;</code>. Example <code>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</code>.</li>
<li id="help-azure-username" data-help-entry="azure-username" tabindex="-1"><b>Azure username</b>: the Azure account you sign in with (e-mail address). Example <code>user@example.com</code>.</li>
<li id="help-azure-vault" data-help-entry="azure-vault" tabindex="-1"><b>Azure vault service</b>: vault entry holding your Azure password, read by <code>azlogin</code> only; add it with <code>jupyterlab-vault vault add</code>. Example <code>azure/example</code>.</li>
<li id="help-azure-role" data-help-entry="azure-role" tabindex="-1"><b>Default role ARN</b>: the AWS IAM role assumed after SAML sign-in, from the AWS account IAM Roles or the SAML app role mapping; also <code>aws configure get azure_default_role_arn --profile &lt;existing&gt;</code>. Example <code>arn:aws:iam::100000000003:role/AdministratorAccess</code>.</li>
<li id="help-azure-region" data-help-entry="azure-region" tabindex="-1"><b>Region</b>: AWS region of the account. Example <code>eu-north-1</code>.</li>
</ul>
<h3>Access portal fields</h3>
<ul>
<li id="help-portal-account" data-help-entry="portal-account" tabindex="-1"><b>Portal account id</b>: 12-digit AWS account id of the role, from the AWS access portal account list or IAM Identity Center console → Accounts; also <code>aws configure get portal_account_id --profile &lt;existing&gt;</code> (or <code>sso_account_id</code>). Example <code>123456789012</code>.</li>
<li id="help-portal-role" data-help-entry="portal-role" tabindex="-1"><b>Portal role name</b>: IAM Identity Center permission set name without the <code>AWSReservedSSO_</code> prefix; also <code>aws configure get portal_role_name --profile &lt;existing&gt;</code> (or <code>sso_role_name</code>). Example <code>AWSAdministratorAccess</code>.</li>
<li id="help-portal-start" data-help-entry="portal-start" tabindex="-1"><b>Portal start URL</b>: IAM Identity Center access portal start URL from your access portal address or IAM Identity Center console → Settings; also <code>aws configure get portal_start_url --profile &lt;existing&gt;</code> (or <code>sso_start_url</code>). Example <code>https://d-xxxxxxxxxx.awsapps.com/start/</code>.</li>
<li id="help-portal-region" data-help-entry="portal-region" tabindex="-1"><b>Region</b>: AWS region of the account. Example <code>eu-north-1</code>.</li>
</ul>
<h3>Static key fields</h3>
<ul>
<li id="help-static-service" data-help-entry="static-service" tabindex="-1"><b>Vault service</b>: vault entry holding the static access key (entry <code>aws/&lt;name&gt;</code>: username Access key ID, password Secret access key); optional and defaults to the profile name; add it with <code>jupyterlab-vault vault add</code>. Example <code>acme-static</code>.</li>
<li id="help-static-region" data-help-entry="static-region" tabindex="-1"><b>Region</b>: AWS region of the account; optional for static keys. Example <code>eu-north-1</code>.</li>
</ul>
<h3>Example profile: acme-dev-readonly</h3>
<table class="al-help-table">
<thead><tr><th>Field</th><th>Example value</th></tr></thead>
<tbody>
<tr><td>Profile name</td><td>acme-dev-readonly</td></tr>
<tr><td>Method</td><td>Azure SAML</td></tr>
<tr><td>Group / Vault category</td><td>Acme / Work/Acme</td></tr>
<tr><td>Azure tenant id</td><td>11111111-2222-3333-4444-555555555555</td></tr>
<tr><td>Azure app id URI</td><td>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</td></tr>
<tr><td>Azure username</td><td>user@example.com</td></tr>
<tr><td>Azure vault service</td><td>azure/example</td></tr>
<tr><td>Default role ARN</td><td>arn:aws:iam::100000000003:role/AdministratorAccess</td></tr>
<tr><td>Region</td><td>eu-north-1</td></tr>
</tbody>
</table>`;
function renderConfig() {
  if (!METHODS[addMethod]) addMethod = 'saml-passkey';
  const rows = [];
  for (const g of [{key: '', profiles: profiles.filter(p => !groupKey(p))}, ...groups()]) {
    for (const p of g.profiles) {
      const methodKey = methodKeyOf(p), eligible = autoEligible(p), autoOn = eligible && !!p.auto_renew;
      rows.push(`<div class="al-cfg-row" data-group="${esc(g.key)}"${colourAttr(g.key)} data-cfg-row="${esc(p.name)}">` +
        `<button class="al-cfg-head" type="button" aria-expanded="false">` +
          `<span class="al-cfg-profile"><span class="al-cfg-dot"></span>${esc(p.name)}</span>` +
          `<span class="al-cfg-chip" data-state="${configured(p) ? 'ready' : 'unconfigured'}">${configured(p) ? 'READY' : 'UNCONFIGURED'}</span>` +
          `<span class="al-cfg-chevron" aria-hidden="true">▸</span>` +
        `</button>` +
        `<div class="al-cfg-body" hidden>` +
          `<label class="al-cfg-flabel" for="cfg-method-${esc(p.name)}">Authentication method</label>` +
          methodComboHtml('cfg-method-' + p.name, 'cfg-method-list-' + p.name, methodKey, 'Authentication method for ' + p.name, 'Authentication method: SAML passkey, SAML azlogin, portal token or static vault') +
          `<label class="al-cfg-flabel" for="cfg-link-${esc(p.name)}">Setup link</label>` +
          `<input class="al-input al-cfg-link-input" id="cfg-link-${esc(p.name)}" type="text" value="${esc(p.setup_link_set ? p.setup_link : '')}" placeholder="${esc(p.setup_link || '')}" aria-label="Setup link for ${esc(p.name)}" title="The address Sign in opens - Azure SAML entry URL or portal start URL">` +
          (eligible ? autoControlHtml(p, autoOn) : `<span class="al-cfg-auto-placeholder" aria-hidden="true"></span>`) +
          `<div class="al-cfg-group-row">` +
            `<label class="al-cfg-glabel" for="cfg-group-${esc(p.name)}">Group</label>` +
            `<div class="al-combo" data-combo="group">` +
              `<input class="al-input al-cfg-group-input" id="cfg-group-${esc(p.name)}" type="text" autocomplete="off" role="combobox" aria-autocomplete="list" aria-haspopup="listbox" aria-expanded="false" aria-controls="cfg-group-list-${esc(p.name)}" value="${esc(normGroup(p.group))}" placeholder="${esc(GROUP_PLACEHOLDER)}" aria-required="true" aria-label="Group for ${esc(p.name)}" title="Profile group: pick an existing group or type a new group name">` +
              `<button class="al-combo-toggle" type="button" aria-label="Show group options" title="Show group options" aria-expanded="false" aria-controls="cfg-group-list-${esc(p.name)}"><span aria-hidden="true">▾</span></button>` +
              `<ul class="al-combo-list" id="cfg-group-list-${esc(p.name)}" role="listbox" aria-label="Group options" hidden></ul>` +
            `</div>` +
          `</div>` +
          `<div class="al-cfg-category-row">` +
            `<label class="al-cfg-glabel" for="cfg-category-${esc(p.name)}">Vault category</label>` +
            textComboHtml('category', CATEGORY_PLACEHOLDER, 'cfg-category-' + p.name, 'cfg-category-list-' + p.name,
              'Vault category for ' + p.name, CATEGORY_TITLE, p.vault_category, 'al-input al-cfg-category-input') +
          `</div>` +
          `<div class="al-cfg-region-row">` +
            `<label class="al-cfg-glabel" for="cfg-region-${esc(p.name)}">Region</label>` +
            textComboHtml('region', REGION_PLACEHOLDER, 'cfg-region-' + p.name, 'cfg-region-list-' + p.name, 'Region for ' + p.name,
              'AWS region for the profile: pick a standard region or type your own',
              p.region || '', 'al-input al-cfg-region-input') +
          `</div>` +
          `<div class="al-cfg-confirm" hidden><b>${esc(p.name)}</b> will be removed from the bridge and the accounts panel; its ~/.aws/config section and vault entries stay.</div>` +
          `<div class="al-cfg-actionbar">` +
            `<button class="al-btn al-cfg-rename" type="button" data-rename="${esc(p.name)}" aria-label="Rename profile ${esc(p.name)}">Rename</button>` +
            `<span class="al-cfg-actions">` +
              `<button class="al-btn al-cfg-remove" type="button" data-remove="${esc(p.name)}" aria-label="Remove profile ${esc(p.name)}">Remove</button>` +
              `<button class="al-btn al-cfg-save" type="button" data-save="${esc(p.name)}">Save</button>` +
            `</span>` +
          `</div>` +
        `</div>` +
      `</div>`);
    }
  }
  const kept = $('cfg-error');  // a render keeps the banner node; clearBanners() empties it
  $('view-config').innerHTML =
    `<div class="al-view-head"><div><div class="al-view-title">Configuration</div><div class="al-view-sub">Set each profile's group, authentication method and setup link</div></div></div>` +
    `<div class="al-config-body">` +
      `<div class="al-cfg-headrow" aria-hidden="true"><span>Authentication method</span><span>Setup link</span><span>Auto-renew</span></div>` +
      rows.join('') +
      `<div class="al-cfg-addbar"><button class="al-btn al-cfg-addbtn" id="cfg-add-toggle" type="button" aria-expanded="${addOpen}" aria-controls="cfg-add">Add configuration</button></div>` +
      `<div class="al-banner" id="cfg-error" role="alert" hidden></div>` +
      `<p class="al-config-foot">Setup link: what Sign in opens. Auto-renew works only for Access portal · token profiles with a stored portal token; SAML cannot auto-renew.</p>` +
    `</div>` +
    `<div class="al-cfg-overlay" id="cfg-add-layer"${addOpen ? '' : ' hidden'}>` +
      `<div class="al-cfg-add" id="cfg-add" role="dialog" aria-modal="true" aria-labelledby="cfg-add-title" tabindex="-1"${addOpen ? '' : ' hidden'}>` +
        `<h2 class="al-cfg-add-title" id="cfg-add-title">Add configuration</h2>` +
        `<div class="al-cfg-add-fields">` +
          addLabelRow('Profile name', 'cfg-add-profile') +
          `<div class="al-combo" data-combo="profile">` +
            `<input class="al-input" id="cfg-add-profile" type="text" autocomplete="off" role="combobox" aria-autocomplete="list" aria-haspopup="listbox" aria-expanded="false" aria-controls="cfg-add-profile-list" placeholder="Pick a configured profile or type a new name" aria-label="Profile name" title="AWS config profile name: pick an existing profile or type a new name using letters, digits, _ . -">` +
            `<button class="al-combo-toggle" type="button" aria-label="Show profile options" title="Show profile options" aria-expanded="false" aria-controls="cfg-add-profile-list"><span aria-hidden="true">▾</span></button>` +
            `<ul class="al-combo-list" id="cfg-add-profile-list" role="listbox" aria-label="Profile options" hidden></ul>` +
          `</div>` +
          addLabelRow('Authentication method', 'cfg-add-method') +
          methodComboHtml('cfg-add-method', 'cfg-add-method-list', addMethod, 'Authentication method', 'Authentication method: SAML passkey, SAML azlogin, portal token or static vault') +
          addLabelRow('Group', 'cfg-add-group') +
          `<div class="al-combo" data-combo="group">` +
            `<input class="al-input" id="cfg-add-group" type="text" autocomplete="off" role="combobox" aria-autocomplete="list" aria-haspopup="listbox" aria-expanded="false" aria-controls="cfg-add-group-list" placeholder="${esc(GROUP_PLACEHOLDER)}" aria-required="true" aria-label="Group" title="Profile group: pick an existing group or type a new group name">` +
            `<button class="al-combo-toggle" type="button" aria-label="Show group options" title="Show group options" aria-expanded="false" aria-controls="cfg-add-group-list"><span aria-hidden="true">▾</span></button>` +
            `<ul class="al-combo-list" id="cfg-add-group-list" role="listbox" aria-label="Group options" hidden></ul>` +
          `</div>` +
          addLabelRow('Vault category', 'cfg-add-category') +
          textComboHtml('category', CATEGORY_PLACEHOLDER, 'cfg-add-category', 'cfg-add-category-list', 'Vault category', CATEGORY_TITLE) +
        `</div>` +
        `<div class="al-cfg-add-fields" id="cfg-add-fields">${addFieldsHtml(addMethod)}</div>` +
        `<div class="al-banner" id="cfg-add-error" role="alert" hidden></div>` +
        `<div class="al-cfg-add-foot">` +
          `<button class="al-btn" id="cfg-add-cancel" type="button">Cancel</button>` +
          `<button class="al-btn accept" id="cfg-add-submit" type="button">Add</button>` +
        `</div>` +
      `</div>` +
    `</div>` +
    `<div class="al-cfg-overlay al-cfg-help-overlay" id="cfg-add-help-layer"${helpOpen ? '' : ' hidden'}>` +
      `<div class="al-cfg-add al-cfg-help" id="cfg-add-help-dialog" role="dialog" aria-modal="true" aria-labelledby="cfg-add-help-title" tabindex="-1">` +
        `<div class="al-cfg-add-head">` +
          `<h2 class="al-cfg-add-title" id="cfg-add-help-title">Where to get the values</h2>` +
          `<button class="al-btn accept" id="cfg-add-help-close" type="button">Close</button>` +
        `</div>` +
        `<div class="al-cfg-help-body">${ADD_HELP_HTML}</div>` +
      `</div>` +
    `</div>`;
  if (kept) $('cfg-error').replaceWith(kept);
}
function renderAll() {
  if (selected && !current()) selected = null;
  renderSidebar();
  $('view-dashboard').hidden = configOpen || !!selected;
  $('view-account').hidden = configOpen || !selected;
  $('view-config').hidden = !configOpen;
  if (configOpen) renderConfig();
  else {
    setAddModal(false);
    resetAddForm();
    $('view-config').innerHTML = '';  // no configuration fields on the dashboard or master view
    if (selected) renderMaster();
    else renderDashboard();
  }
  markSelected();
}
function setHash(hash) { try { history.replaceState(null, '', location.pathname + location.search + (hash || '')); } catch (e) {} }
function selectAccount(name) {
  const p = profiles.find(x => x.name === name);
  if (!p) return;
  const same = selected === name;
  clearWaits(PORTAL_WAIT, name);
  if (p.kind === 'saml') clearWaits(SAML_WAIT, name);  // another kind keeps it: the answer still goes to the profile that waits
  if (signInOpened[p.kind] !== name) delete signInOpened[p.kind];
  if (same && signing[name] === PORTAL_WAIT) { delete signing[name]; clearSignInTimer(name); delete signInOpened.portal; }
  if (!same) { pasteDraft = ''; clearBanners(); }
  configOpen = false; selected = name;
  setHash('');
  renderAll();
}
async function showConfig() {
  if (configOpen && currentView === 'aws') return;
  clearBanners();
  configOpen = true; selected = null;
  goView('aws', {replace: true, hash: '#config', keepConfig: true});
  loadGroupColours().then(renderSidebar);
  const why = await loadCandidates();
  showCandidatesError(why);
}
async function loadGroupColours() {
  let c = null;
  try { c = await authFetch('group-colours', {cache: 'no-store'}); } catch (e) {}
  if (c && c.ok) {
    try { storeGroupColours((await c.json()).colours); return; } catch (e) {}
  }
  storeGroupColours({});
}
async function loadProfiles(opts) {
  let j;
  try {
    const r = await authFetch('profiles', {cache: 'no-store'});
    j = await r.json();
    if (!Array.isArray(j)) throw (j && j.error) || ('HTTP ' + r.status);  // the reason text, as loadCandidates gives it
  } catch (e) { loadFailed = String(e); throw e; }
  profiles = j.map(n => {  // a profile keeps its object, so a request that waits sees a rename
    const p = profiles.find(x => x.name === n.name && x.kind === n.kind);
    return p ? Object.assign(p, n) : n;
  });
  loadFailed = '';
  updatedAt = Date.now();
  if (opts && opts.colours) await loadGroupColours();
}
function acceptRow(name, values) {  // the bridge accepted an action: the row holds the new state also when the reload fails
  const p = profiles.find(x => x.name === name); if (p) Object.assign(p, values);
}
let colourMenu = null;  // open group colour menu: {el, key, label, busy}
function colourMenuHtml(key) {
  const chosen = groupColour(key);
  const items = COLOUR_SCHEMES.map(s => {
    const sel = chosen === s.id;
    return `<button type="button" class="al-cmenu-item${sel ? ' is-selected' : ''}" role="menuitemradio" aria-checked="${sel}" data-colour="${s.id}">` +
      `<span class="al-cmenu-sw" aria-hidden="true"></span><span class="al-cmenu-name">${s.name}</span><span class="al-cmenu-tick" aria-hidden="true">✓</span></button>`;
  }).join('');
  const dsel = !chosen;
  return `<div class="al-cmenu-head" role="presentation">Group colour</div>${items}` +
    `<div class="al-cmenu-sep" role="separator"></div>` +
    `<button type="button" class="al-cmenu-item${dsel ? ' is-selected' : ''}" role="menuitemradio" aria-checked="${dsel}" data-colour="default">` +
      `<span class="al-cmenu-sw is-default" aria-hidden="true"></span><span class="al-cmenu-name">Default</span><span class="al-cmenu-tick" aria-hidden="true">✓</span></button>` +
    `<div class="al-cmenu-error" role="alert" hidden></div>`;
}
function focusGroupHead(key) {
  const head = [...document.querySelectorAll('#groups .al-group-head')]
    .find(h => h.closest('.al-group').dataset.group === key);
  if (head) head.focus();
}
function closeColourMenu() {
  if (!colourMenu) return;
  const m = colourMenu; colourMenu = null; m.el.remove();
}
function setColourMenuError(text) {
  if (!colourMenu) return;
  const err = colourMenu.el.querySelector('.al-cmenu-error');
  if (!err) return;
  err.hidden = !text; err.textContent = text || '';
  const r = colourMenu.el.getBoundingClientRect();
  placeColourMenu(colourMenu.el, r.left, r.top);  // the error line makes the menu higher
  err.scrollIntoView({block: 'nearest'});
}
function placeColourMenu(el, x, y) {
  const pad = 8, rect = el.getBoundingClientRect();
  el.style.left = Math.max(pad, Math.min(x, Math.max(pad, innerWidth - rect.width - pad))) + 'px';
  el.style.top = Math.max(pad, Math.min(y, Math.max(pad, innerHeight - rect.height - pad))) + 'px';
}
function openColourMenu(key, label, x, y) {
  closeColourMenu();
  const el = document.createElement('div');
  el.className = 'al-cmenu'; el.id = 'group-colour-menu';
  el.setAttribute('role', 'menu'); el.setAttribute('aria-label', 'Group colour for ' + label);
  el.dataset.group = key;
  el.innerHTML = colourMenuHtml(key);
  el.style.left = '0px'; el.style.top = '0px';
  document.body.appendChild(el);
  placeColourMenu(el, x, y);
  colourMenu = {el: el, key: key, label: label, busy: false};
  const current = el.querySelector('.al-cmenu-item.is-selected') || el.querySelector('.al-cmenu-item');
  if (current) current.focus();
}
async function chooseGroupColour(key, colour) {
  if (!colourMenu || colourMenu.busy) return;
  const m = colourMenu, el = m.el;
  m.busy = true;
  setColourMenuError('');
  try {
    const {r, j} = await postJson('group-colour', {group: key, colour: colour});
    if (!r.ok || j.error) throw new Error(j.error || ('HTTP ' + r.status));
    if (j.colours && typeof j.colours === 'object' && !Array.isArray(j.colours)) storeGroupColours(j.colours);
    else if (colour) groupColours[key] = colour; else delete groupColours[key];
    const c = groupColour(key);
    document.querySelectorAll('#groups .al-group[data-group], .al-grow[data-group], .al-cfg-row[data-group]').forEach(el => {
      if (el.dataset.group !== key) return;
      if (c) el.dataset.colour = c; else delete el.dataset.colour;
    });
    if (colourMenu && colourMenu.key === key && colourMenu !== m) {
      colourMenu.el.querySelectorAll('.al-cmenu-item').forEach(item => {
        const selected = item.dataset.colour === 'default' ? !c : item.dataset.colour === c;
        item.classList.toggle('is-selected', selected);
        item.setAttribute('aria-checked', String(selected));
      });
    }
    if (colourMenu === m) {
      closeColourMenu();
      focusGroupHead(key);
    }
  } catch (e) {
    if (colourMenu === m) {
      m.busy = false;
      setColourMenuError('Group colour not saved: ' + (e && e.message ? e.message : e));
    }
  }
}
function rowAutoView(row) {
  const p = profiles.find(x => x.name === row.dataset.cfgRow);
  if (!p) return null;
  const ctl = row.querySelector('.al-combo[data-combo="method"] [role="combobox"]');
  return ctl ? Object.assign({}, p, {method: methodValue(ctl)}) : p;
}
function setRowAuto(row, on) {
  if (!row) return;
  const sw = row.querySelector('.jp-switch'), txt = row.querySelector('.al-cfg-auto-text');
  if (sw) sw.setAttribute('aria-checked', String(on));
  if (!txt) return;
  const state = autoStateOf(rowAutoView(row), on);
  if (!state) return;
  txt.textContent = state === 'not-started' ? 'not started' : state;
  txt.classList.toggle('on', state === 'on');
  txt.classList.toggle('broken', state === 'broken');
  txt.classList.toggle('not-started', state === 'not-started');
}
function setRowAutoControl(row, show, on) {
  const p = profiles.find(x => x.name === row.dataset.cfgRow);
  const link = row.querySelector('.al-cfg-link-input');
  if (!p || !link) return;
  const existing = row.querySelector('.al-cfg-auto');
  if (show) {
    if (existing) { setRowAuto(row, on); return; }
    const ph = row.querySelector('.al-cfg-auto-placeholder');
    if (ph) ph.remove();
    link.insertAdjacentHTML('afterend', autoControlHtml(rowAutoView(row) || p, on));
  } else {
    const label = row.querySelector('.al-cfg-flabel[for^="cfg-auto-"]');
    if (label) label.remove();
    if (existing) existing.remove();
    if (!row.querySelector('.al-cfg-auto-placeholder')) link.insertAdjacentHTML('afterend', `<span class="al-cfg-auto-placeholder" aria-hidden="true"></span>`);
  }
}
function setCfgChip(row, p) {
  const chip = row && row.querySelector('.al-cfg-chip');
  if (!chip) return;
  const prof = p || profiles.find(x => x.name === row.dataset.cfgRow);
  const state = row.dataset.dirty === '1' ? 'dirty' : (prof && configured(prof) ? 'ready' : 'unconfigured');
  chip.dataset.state = state;
  chip.textContent = state === 'dirty' ? 'DIRTY' : state === 'ready' ? 'READY' : 'UNCONFIGURED';
}
function toggleCfgRow(row) {
  if (!row) return;
  const btn = row.querySelector('.al-cfg-head'), body = row.querySelector('.al-cfg-body');
  if (!btn || !body) return;
  const open = btn.getAttribute('aria-expanded') !== 'true';
  if (open) {
    document.querySelectorAll('.al-cfg-row').forEach(other => {
      if (other === row) return;
      const otherBtn = other.querySelector('.al-cfg-head'), otherBody = other.querySelector('.al-cfg-body');
      if (otherBtn) otherBtn.setAttribute('aria-expanded', 'false');
      if (otherBody) otherBody.hidden = true;
      if (typeof resetRemoveConfirm === 'function') resetRemoveConfirm(other);
      closeRename(other);
    });
  } else closeRename(row);
  btn.setAttribute('aria-expanded', String(open));
  body.hidden = !open;
}
function closeRename(row) {
  if (!row) return;
  const form = row.querySelector('.al-cfg-rename-row');
  if (form) form.remove();
}
function openRename(btn) {
  const row = btn.closest('.al-cfg-row'); if (!row) return;
  const name = row.dataset.cfgRow, body = row.querySelector('.al-cfg-body');
  const bar = body && body.querySelector('.al-cfg-actionbar');
  if (!name || !bar) return;
  closeRename(row);
  bar.insertAdjacentHTML('beforebegin',
    `<div class="al-cfg-rename-row">` +
      `<label class="al-cfg-rlabel" for="cfg-rename-${esc(name)}">New profile name</label>` +
      `<input class="al-input al-cfg-rename-input" id="cfg-rename-${esc(name)}" data-rename-input="${esc(name)}" type="text" value="${esc(name)}" aria-label="New profile name" title="Renames the bridge entry and the ~/.aws/config profile to the new name">` +
      `<button class="al-btn al-cfg-rename-confirm" type="button" data-rename-confirm="${esc(name)}">Confirm rename</button>` +
      `<button class="al-btn al-cfg-rename-cancel" type="button" data-rename-cancel="${esc(name)}">Cancel</button>` +
    `</div>`);
  const inp = body.querySelector('.al-cfg-rename-input');
  if (inp) { inp.focus(); inp.select(); }
}
async function onRenameConfirm(btn) {
  const row = btn.closest('.al-cfg-row'); if (!row) return;
  let name = btn.dataset.renameConfirm;
  const inp = row.querySelector('.al-cfg-rename-input');
  if (!inp) return;
  const newName = inp.value, err = $('cfg-error');
  holdReasons(err);
  btn.disabled = true;
  let renamed = false;
  try {
    const {j} = await postJson('rename', {profile: name, name: newName});
    if (j.error) {
      showReason(err, 'Profile not renamed: ' + j.error, false, name);
      return;
    }
    closeRename(row);
    renamed = true;
    const next = j.name || newName;
    acceptRow(name, {name: next});
    renameSignIn(name, next);
    if (selected === name) selected = next;
    name = next;
    renderSidebar();  // also when the reload fails
    await loadProfiles();
    const why = await loadCandidates();
    renderAll();
    showCandidatesError(why);
  } catch (e) {
    showReason(err, (renamed ? 'Profile renamed; the list could not be reloaded: ' : 'Profile not renamed: ') + e, renamed, name);
  } finally { if (btn.isConnected) btn.disabled = false; if (err) err.scrollIntoView({block: 'nearest'}); }
}
async function onSaveConfig(btn) {
  const row = btn.closest('.al-cfg-row'); if (!row) return;
  const name = btn.dataset.save;
  const methodCtl = row.querySelector('.al-combo[data-combo="method"] [role="combobox"]');
  const inp = row.querySelector('.al-cfg-link-input'), sw = row.querySelector('.jp-switch');
  const grp = row.querySelector('.al-cfg-group-input'), reg = row.querySelector('.al-cfg-region-input');
  const cat = row.querySelector('.al-cfg-category-input');
  const err = $('cfg-error');
  holdReasons(err);
  btn.disabled = true;
  let saved = false;
  try {
    const {j} = await postJson('config', {profile: name, method: methodValue(methodCtl), setup_link: inp.value.trim(),
      auto_renew: !!sw && sw.getAttribute('aria-checked') === 'true',
      group: grp ? grp.value.trim() : '', region: reg ? reg.value.trim() : '',
      vault_category: cat ? cat.value.trim() : ''});
    if (j.error) { row.dataset.dirty = '1'; setCfgChip(row); showReason(err, 'Configuration not saved: ' + j.error, false, name); return; }
    saved = true;
    loadVaultCategories();  // not awaited: a slow vault does not delay the Save
    await loadProfiles();
    const p = profiles.find(x => x.name === name);
    if (p) {
      setMethodValue(methodCtl, p.method); inp.value = p.setup_link_set ? p.setup_link : ''; inp.placeholder = p.setup_link || '';
      if (grp) grp.value = normGroup(p.group);
      if (reg) reg.value = p.region || '';
      if (cat) cat.value = p.vault_category || '';
      row.dataset.group = groupKey(p);
      const rowColour = groupColour(groupKey(p));
      if (rowColour) row.dataset.colour = rowColour; else delete row.dataset.colour;
      delete row.dataset.cfgAuto;
      setRowAutoControl(row, autoEligible(p), !!p.auto_renew);
      setRowAuto(row, !!p.auto_renew);
    }
    refreshCombos();
    delete row.dataset.dirty;
    setCfgChip(row, j);
    renderSidebar();
    btn.textContent = 'Saved';
    setTimeout(() => { if (btn.isConnected) btn.textContent = 'Save'; }, 1400);
  } catch (e) {
    if (!saved) { row.dataset.dirty = '1'; setCfgChip(row); }
    showReason(err, (saved ? 'Configuration saved; the list could not be reloaded: ' : 'Configuration not saved: ') + e, saved, name);
  } finally { btn.disabled = false; btn.focus(); if (err) err.scrollIntoView({block: 'nearest'}); }
}
function resetRemoveConfirm(row) {
  clearTimeout(row._disarmTimer); delete row._disarmTimer;
  const btn = row.querySelector('[data-remove]'), note = row.querySelector('.al-cfg-confirm');
  delete row.dataset.confirming;
  if (btn) {
    btn.textContent = 'Remove';
    btn.setAttribute('aria-label', 'Remove profile ' + btn.dataset.remove);
    btn.classList.remove('confirming');
  }
  if (note) note.hidden = true;
}
async function onRemoveConfig(btn) {
  const row = btn.closest('.al-cfg-row'); if (!row) return;
  const name = btn.dataset.remove, err = $('cfg-error');
  holdReasons(err);
  if (row.dataset.confirming !== '1') {
    showReason(err);  // the first click sends no request
    row.dataset.confirming = '1';
    btn.textContent = 'Confirm remove';
    btn.setAttribute('aria-label', 'Confirm remove profile ' + name);
    btn.classList.add('confirming');
    row.querySelector('.al-cfg-confirm').hidden = false;
    clearTimeout(row._disarmTimer);
    row._disarmTimer = setTimeout(() => { delete row._disarmTimer; resetRemoveConfirm(row); }, 4000);
    return;
  }
  clearTimeout(row._disarmTimer); delete row._disarmTimer;
  btn.disabled = true;
  let removed = false;
  try {
    const {j} = await postJson('remove', {profile: name});
    if (j.error) { resetRemoveConfirm(row); showReason(err, 'Profile not removed: ' + j.error, false, name); return; }
    removed = true;
    await loadProfiles();
    const why = await loadCandidates();
    renderAll();
    showCandidatesError(why);
  } catch (e) {
    resetRemoveConfirm(row);
    showReason(err, (removed ? 'Profile removed; the list could not be reloaded: ' : 'Profile not removed: ') + e, removed, name);
  } finally { if (btn.isConnected) btn.disabled = false; if (err) err.scrollIntoView({block: 'nearest'}); }
}
async function onCacheClick() {
  const p = current(), sw = $('cache'); if (!p || !sw) return;
  clearBanners(true);
  const on = sw.getAttribute('aria-checked') !== 'true';
  sw.setAttribute('aria-checked', String(on));
  let j = null;
  try {
    j = (await postJson('settings', {profile: p.name, cache_token: on})).j;
    if (!j.error) acceptRow(p.name, {cache_token: j.cache_token, ...(!j.cache_token && {token_cached: false})});
    await loadProfiles();
    renderSidebar(); renderMaster();
    if (j.error) showReason(bannerOf(p.name), 'Setting not saved: ' + j.error);
  } catch (e) {
    const saved = !!j && !j.error;
    renderSidebar(); renderSession();  // draws the row: the accepted state, else the state before the click
    showReason(bannerOf(p.name), saved ? 'Setting saved; the list could not be reloaded: ' + e : 'Setting not saved: ' + (j ? j.error : e), saved);
  }
}
const STARTING = new Set();  // profiles whose device login start request is in flight
function clearDevice(profile) {
  const d = DEVICE[profile];
  if (!d) return;
  if (d.timer) clearTimeout(d.timer);
  if (d.tick) clearInterval(d.tick);
  delete DEVICE[profile];
}
async function finishLastingEnable(name, error, done) {  // done: the bridge's answer to an approval that is done
  clearDevice(name);
  delete signing[name];
  let why = error ? 'Auto-renew failed: ' + error : '';
  if (done) acceptRow(name, {token: true, refresh_token: true, auto_renew: true, expires: done.expires, issued: new Date().toISOString(),
    renews_at: new Date(new Date(done.expires) - RENEW_AHEAD_MS)});
  try { await loadProfiles(); } catch (e) { why = why || (done ? 'Auto-renew turned on; the list could not be reloaded: ' : '') + e; }
  const show = (error || done) && profiles.some(x => x.name === name);  // an approval that fails, expires or is done opens its profile
  const typed = [...document.querySelectorAll('#cfg-add input:not([readonly]), .al-cfg-rename-input')].some(i => i.value !== i.defaultValue);
  const unsaved = configOpen ? typed || !!document.querySelector('.al-cfg-row[data-dirty="1"]') : !!selected && selected !== name && !!pasteDraft;
  const banner = $(configOpen ? 'cfg-error' : selected ? 'error' : '');
  if (show && !unsaved && !(banner && !banner.hidden)) {  // a reason that stands there keeps its view open too
    if (configOpen || selected !== name) { pasteDraft = ''; clearBanners(); }
    configOpen = false; selected = name; setHash('');
    renderAll();
  } else renderOpenView();
  const row = document.querySelector(`.al-cfg-row[data-cfg-row="${CSS.escape(name)}"]`);
  if (done && row && row.dataset.cfgAuto === undefined) setRowAuto(row, true);  // else a Save of this row turns the approval off
  const own = shows(name);
  const err = own || show ? $(configOpen ? 'cfg-error' : 'error') : null;  // another view shows the reason with the profile's name
  if (why && err) {  // one line per reason, below the ones that stand there
    const text = (own ? why : name + ': ' + why).replace(/\s+/g, ' '), shown = reasonsOf(err);
    if (!shown.some(r => r.text === text)) setReasons(err, [...shown, {text, approval: name, reload: !error}]);
    err.scrollIntoView({block: 'nearest'});
  }
}
async function cancelDeviceLogin(name) {
  try {
    const {j} = await postJson('portal-device', {profile: name, cancel: true});
    return j.error || null;
  } catch (e) { return String(e); }
}
async function expireLasting(name) {
  await cancelDeviceLogin(name);
  if (!DEVICE[name]) return;
  await finishLastingEnable(name, 'the approval code expired');
}
function tickLasting() {  // the strip of the open profile
  const d = DEVICE[selected]; if (!d) return;
  const ex = $('lasting-expiry'); if (!ex) return;
  if (d.deadline - Date.now() <= 0) { ex.textContent = 'Code expired'; return; }  // the next poll ends it; one that waits for the vault unlock ends first
  ex.textContent = 'Code expires in ' + fmtCountdown(d.deadline - Date.now());
}
async function pollPortalDevice(name, deadline) {
  const d = DEVICE[name];
  if (!d) return;
  if (Date.now() >= deadline) { await expireLasting(name); return; }
  try {
    const r = await authFetch('portal-device?profile=' + encodeURIComponent(name));
    const j = await readJson(r);
    if (!DEVICE[name] || DEVICE[name] !== d) return;
    if (j.status === 'done') { await finishLastingEnable(name, null, j); return; }
    if (j.status === 'pending' && !j.error) {
      d.timer = setTimeout(() => { pollPortalDevice(name, deadline); }, 2000);
      return;
    }
    await finishLastingEnable(name, j.error || 'unexpected answer from the bridge');
  } catch (e) {
    if (!DEVICE[name] || DEVICE[name] !== d) return;
    await finishLastingEnable(name, String(e));
  }
}
async function startLastingAutoRenew() {
  const p = current();
  if (!p || p.kind !== 'portal') return;
  const name = p.name;
  if (DEVICE[name] || STARTING.has(name)) return;
  STARTING.add(name);
  try {
    const {j} = await postJson('portal-device', {profile: name});
    if (j.error || !j.url) {
      renderSession();
      showReason(bannerOf(name), 'Auto-renew failed: ' + (j.error || 'no approval URL returned'));
      return;
    }
    const deadline = Date.now() + Math.max(1, Number(j.expires_in) || 600) * 1000;
    const d = {url: String(j.url), user_code: String(j.user_code || ''), deadline: deadline, timer: null, tick: null};
    DEVICE[name] = d;
    signing[name] = APPROVAL_WAIT;
    renderSidebar();
    renderSession();
    d.tick = setInterval(tickLasting, 1000);
    d.timer = setTimeout(() => { pollPortalDevice(name, deadline); }, 2000);
  } catch (e) {
    renderSession();
    showReason(bannerOf(name), 'Auto-renew failed: ' + e);
  } finally { STARTING.delete(name); }
}
async function disableLastingAutoRenew(name) {
  const sw = $('lasting');
  if (sw) sw.disabled = true;
  let off = false;
  try {
    const {j} = await postJson('portal-device', {profile: name, disable: true});
    if (j.error) {
      showReason(bannerOf(name), 'Auto-renew failed: ' + j.error);
      return;
    }
    off = true;
    acceptRow(name, {refresh_token: false, auto_renew: false, renews_at: null});
    await loadProfiles();
    renderSidebar(); renderMaster();
  } catch (e) {
    renderSidebar(); renderSession();
    showReason(bannerOf(name), (off ? 'Auto-renew turned off; the list could not be reloaded: ' : 'Auto-renew failed: ') + e, off);
  } finally { const b = $('lasting'); if (b && b.isConnected) b.disabled = false; }
}
async function onLastingClick() {
  const p = current();
  if (!p || p.kind !== 'portal' || DEVICE[p.name] || STARTING.has(p.name)) return;
  clearBanners(true, p.name);
  if (p.refresh_token) { await disableLastingAutoRenew(p.name); return; }
  await startLastingAutoRenew();
}
async function copyLastingCode() {
  const p = current(), d = p && DEVICE[p.name], btn = $('lasting-copy');
  if (!d || !d.user_code) return;
  await copyText(d.user_code);
  if (btn) { btn.textContent = 'Copied'; setTimeout(() => { if (btn.isConnected) btn.textContent = 'Copy'; }, 1500); }
}
async function cancelLastingAutoRenew() {
  const p = current(); if (!p || !DEVICE[p.name]) return;
  clearBanners(true, p.name);
  const error = await cancelDeviceLogin(p.name);
  if (error) showReason(bannerOf(p.name));
  await finishLastingEnable(p.name, error);
}
// A banner shows one reason per line, {text, approval: the profile whose approval ended, reload: the next good refresh removes it}
function reasonsOf(err) { return err.hidden ? [] : err.reasons || []; }
function setReasons(err, reasons) {
  err.reasons = reasons; err.textContent = reasons.map(r => r.text).join('\n'); err.hidden = !reasons.length;
}
function holdReasons(err, name) {  // an action starts: the banner empties; showReason() returns the reasons of approvals, except that of name
  if (!err) return;
  err.held = [...(err.held || []), ...reasonsOf(err)].filter(r => r.approval && r.approval !== name);
  setReasons(err, []);
}
function showReason(err, text, reload, name) {  // the reason of the user's action, below those of approvals and of actions that ran beside it
  if (err && !err.isConnected) {  // CONFIG closed during the request: the open view shows the reason, with the profile's name when it shows another one
    err = $(configOpen ? 'cfg-error' : 'error');
    if (name && !shows(name) && !text.startsWith(name + ': ')) text = name + ': ' + text;  // a reason that moves a second time has the name
  }
  if (!err) return;
  const reasons = [...(err.held || []), ...reasonsOf(err), ...(text ? [{text, reload, name}] : [])];
  err.held = [];
  setReasons(err, reasons.filter((r, i) => reasons.findIndex(x => x.text === r.text) === i));
  if (text) err.scrollIntoView({block: 'nearest'});
}
let acts = 0;  // user actions that have not ended
async function act(action) {  // when the last one ends, a reason that no failure returned has been acted on
  acts++;
  try { await action; } finally {
    if (!--acts) for (const id of ['error', 'cfg-error', 'cfg-add-error']) { const err = $(id); if (err) err.held = []; }
  }
}
function clearBanners(acting, name) {  // only the user's request or navigation clears a reason; a render the user did not start keeps it
  const row = $('go-link-row'), link = $('go-link');
  if (row) row.hidden = true;
  if (link) link.removeAttribute('href');
  for (const id of ['error', 'cfg-error', 'cfg-add-error']) { const err = $(id); holdReasons(err, name); if (err && !acting) err.held = []; }
}
async function onRenewNow() {
  const p = current(), btn = $('renew-now'); if (!p || !btn) return;
  const name = p.name;
  holdReasons($('error'));
  renewing.add(name);
  btn.disabled = true;
  renderRenewActivity(current());
  let renewed = false;
  try {
    const {j} = await postJson('renew', {profile: name});
    if (j.error) {
      showReason(bannerOf(name), 'Renewal failed: ' + j.error);
      return;
    }
    renewed = true;
    await loadProfiles();
    renderSidebar();
    renderMaster();
  } catch (e) {
    showReason(bannerOf(name), (renewed ? 'Renewed; the list could not be reloaded: ' : 'Renewal failed: ') + e, renewed);
  } finally {
    renewing.delete(name);
    const cur = current();
    if (cur) renderRenewActivity(cur);
    const b = $('renew-now');
    if (b && b.isConnected && !(cur && renewing.has(cur.name))) b.disabled = false;
  }
}
function setStatus(name, status, word, detail, error) {
  const badge = $('badge'); if (!badge || !shows(name)) return;
  badge.dataset.status = status; badge.textContent = word;
  $('detail').textContent = detail || '';
  if (error) showReason($('error'), error);
}
function setRealStatus(p) {
  const badge = $('badge'); if (!badge || !p || !shows(p.name)) return;
  const st = stateOf(p, Date.now());
  badge.dataset.status = st.status; badge.textContent = st.word;
  $('detail').textContent = st.detail || '';
}
function showSignInBlocked(url, p) {
  renderSidebar();
  if (!shows(p.name)) return;  // a click on the link starts the wait of the open profile
  setRealStatus(p);
  const link = $('go-link'), row = $('go-link-row');
  if (link) link.href = url;
  if (row) row.hidden = false;
  showReason($('error'), 'The browser blocked the sign-in tab. Use "Open sign-in page" or allow pop-ups for this page.');
}
function waitForSignIn(p) {  // the sign-in page opened, by Sign in or by the link shown for a blocked tab
  const methodKey = methodKeyOf(p);
  if (methodKey === 'saml-azlogin' || methodKey === 'static-vault') { setRealStatus(p); renderSidebar(); return; }
  const step = methodKey === 'portal-token' ? PORTAL_WAIT : SAML_WAIT;
  clearWaits(step, p.name);
  signInOpened[p.kind] = p.name;
  signing[p.name] = step;
  startSignInTimer(p.name, step);
  setRealStatus(current());  // another profile can be open: the start route answers later than the click
  renderSidebar();
}
async function signIn() {
  const p = current(); if (!p) return;
  clearBanners(true);
  const methodKey = methodKeyOf(p);
  let url = p.setup_link || '';
  if (methodKey === 'saml-passkey' && !p.setup_link_set) {
    delete signing[p.name];  // a refused click shows no wait of an earlier one
    clearSignInTimer(p.name);
    setRealStatus(p);
    renderSidebar();
    try {
      const r = await authFetch('start?profile=' + encodeURIComponent(p.name));
      const j = await readJson(r);
      if (j.error) return setStatus(p.name, 'error', 'Error', '', 'Sign-in could not start: ' + j.error);
      url = j.url;
    } catch (e) { return setStatus(p.name, 'error', 'Error', '', 'Sign-in could not start: ' + e); }
    if (!profiles.some(x => x.name === p.name)) return;  // removed meanwhile
  }
  if (!url) return setStatus(p.name, 'error', 'Error', '', 'No setup link is configured for this profile');
  clearWaits(PORTAL_WAIT, p.name);
  delete signing[p.name];
  clearSignInTimer(p.name);
  const target = methodKey === 'portal-token' ? 'aws-portal' : methodKey === 'saml-passkey' ? 'azure-saml' : 'aws-external';
  let win = null;
  try { win = window.open(url, target); } catch (e) { win = null; }
  if (!win) return showSignInBlocked(url, p);
  waitForSignIn(p);
}
async function submit(route, data) {  // p.name, read again after each wait: a rename in CONFIG changes it
  const p = current(); if (!p) return;
  clearBanners(true);
  clearSignInTimer(p.name);
  delete signInOpened[p.kind];
  if (p.kind === 'saml') clearWaits(SAML_WAIT, p.name);
  signing[p.name] = route === 'saml' ? 'Assuming the role' : 'Checking the credentials';
  setStatus(p.name, 'busy', 'Signing in', signing[p.name]);
  renderSidebar();
  const go = $('go'); if (go) go.disabled = true;
  let signedIn = false;
  try {
    const {j} = await postJson(route, {profile: p.name, ...data});
    if (j.error) {
      delete signing[p.name];
      if (route === 'portal') clearWaits(PORTAL_WAIT, p.name);
      setStatus(p.name, 'error', 'Error', '', 'Sign-in failed: ' + j.error);
      renderSidebar();
    } else {
      delete signing[p.name];
      if (route === 'portal') clearWaits(PORTAL_WAIT, p.name);
      pasteDraft = '';
      const paste = $('paste'); if (paste) paste.value = '';
      signedIn = true;
      acceptRow(p.name, {expires: j.expires, expires_estimated: !!j.expires_estimated, issued: new Date().toISOString(),
        renews_at: p.auto_renew ? new Date(new Date(j.expires) - RENEW_AHEAD_MS) : null, ...(j.token && {token: true})});  // without a token in the answer the bridge keeps the stored one
      const cfg = $('cfg-error'), late = cfg ? [cfg, $('cfg-add-error')].flatMap(reasonsOf).filter(r => r.name !== undefined) : [];  // the answer closes CONFIG: the reasons of its actions go to the open view; the name of a refused Add can be empty
      if (profiles.some(x => x.name === p.name) && !shows(p.name)) { clearBanners(); selected = p.name; }  // the reason and the link of another profile do not move to this one
      configOpen = false; setHash('');
      if (currentView !== 'aws') goView('aws', {replace: true});
      else renderAll();
      late.forEach(r => showReason(cfg, r.text, r.reload, r.name));
      await loadProfiles();  // after the view opened: a rename that waited for this answer moves the open view
      renderOpenView();
    }
  } catch (e) {
    delete signing[p.name];
    if (route === 'portal') clearWaits(PORTAL_WAIT, p.name);
    renderSidebar();  // before the reason scrolls into view: the row can change the list's height
    if (signedIn) { renderSession(); showReason(bannerOf(p.name), 'Signed in; the list could not be reloaded: ' + e, true); }
    else setStatus(p.name, 'error', 'Error', '', 'Sign-in failed: ' + e);
  }
  finally { const b = $('go'); if (b) b.disabled = false; }
}
function normStartUrl(u) {
  const s = String(u || '').trim();
  if (!s) return '';
  try {
    const x = new URL(s);
    return (x.protocol + '//' + x.host).toLowerCase() + x.pathname.replace(/\/+$/, '');
  } catch (e) {
    return s.replace(/[?#].*$/, '').replace(/\/+$/, '').toLowerCase();
  }
}
function portalProfile(account, start_url) {
  if (openerGone('portal')) return null;
  const ps = grouped().filter(p => p.kind === 'portal'), cur = current();
  const ns = normStartUrl(start_url);
  const acc = account == null ? '' : String(account).trim();
  const matched = p => !!p.start_url && !!ns && normStartUrl(p.start_url) === ns;
  const isWaiting = p => p.name === signInOpened.portal;
  let p = null;
  if (acc) {
    const withAcc = ps.filter(x => String(x.account) === acc);
    if (!withAcc.length) return null;
    p = (cur && cur.kind === 'portal' && String(cur.account) === acc ? cur : null) ||
      withAcc.find(isWaiting) || withAcc.find(matched) || withAcc[0];
  } else {
    const waiting = ps.filter(isWaiting);
    const waitMatch = (ns ? waiting.find(matched) : null) ||
      waiting.find(x => !normStartUrl(x.start_url)) || null;
    const curMatch = cur && cur.kind === 'portal' && matched(cur) ? cur : null;
    const urlMatches = profiles.filter(matched);  // also those without a group
    if (waitMatch) p = waitMatch;
    else if (curMatch) p = curMatch;
    else if (urlMatches.length === 1) p = ps.find(matched) || null;
    else if (!urlMatches.length) p = ps.length === 1 ? ps[0] : null;
  }
  if (p && (selected !== p.name || configOpen)) { clearBanners(); selected = p.name; configOpen = false; setHash(''); renderAll(); }
  return p;
}
function refuseAnswer(msg) {
  const err = $(configOpen ? 'cfg-error' : 'error');
  holdReasons(err);
  showReason(err, msg);
  alert(msg);
}
addEventListener('message', async e => {
  if (AWS_SAML_ORIGIN.test(e.origin) && e.data && e.data.saml) {
    const ps = grouped().filter(x => x.kind === 'saml');
    const p = ps.find(x => x.name === signInOpened.saml) || ps.find(x => x.name === selected) || ps[0];
    if (openerGone('saml')) refuseAnswer('The profile that opened this sign-in is no longer in the list. Select a profile in the AWS bridge view of the Authentication tab and click Sign in.');
    else if (p) {
      if (selected !== p.name || configOpen) { clearBanners(); selected = p.name; configOpen = false; setHash(''); renderAll(); }
      act(submit('saml', {saml: e.data.saml}));
    }
  }
  if (AWS_PORTAL_ORIGIN.test(e.origin) && e.data && e.data.portal) {
    const p = portalProfile(e.data.portal.account_id, e.data.portal.start_url);
    if (p) act(submit('portal', {payload: e.data.portal}));
    else refuseAnswer('No access portal profile matched this bookmarklet; select the profile in the AWS bridge view of the Authentication tab and click its bookmarklet again. A profile without a group gets its group in CONFIG first.');
  }
  const view = ['saml', 'oauth'].find(v => RELAY[v].tab && e.source === RELAY[v].tab);
  if (!view || !e.data || typeof e.data.answer !== 'string') return;
  const R = RELAY[view], from = R.tab;
  from.postMessage('auth-relay-heard', '*');  // without it the bookmarklet copies the answer
  if (R.tabAddress !== R.known) { R.refusal = RELAY_OTHER; relayDraw(view); }
  else if (await relaySend(view, 'relay-answer', e.data.answer)) return from.close();
  from.postMessage({authRelayRefused: R.refusal}, '*');  // any page can read it: no answer text in a reason
});
function sendPaste() {
  const p = current(); if (!p) return;
  const methodKey = methodKeyOf(p);
  const val = ($('paste') || {}).value || '';
  if (methodKey === 'portal-token') act(submit('portal', {payload: val}));
  else act(submit('saml', {saml: val}));
}
function markCfgEdited(e) {
  const row = e.target.closest && e.target.closest('.al-cfg-row');
  if (row && e.target.matches('.al-select,.al-input:not(.al-cfg-rename-input)')) { row.dataset.dirty = '1'; setCfgChip(row); }
}
document.addEventListener('input', markCfgEdited);
document.addEventListener('change', markCfgEdited);
document.addEventListener('change', e => {
  if (e.target && e.target.id === 'cfg-add-method') {
    addMethod = methodValue(e.target);
    renderAddFields(candidateFor((($('cfg-add-profile') || {}).value)));
  }
});
document.addEventListener('input', e => { if (e.target && e.target.id === 'cfg-add-profile') prefillAddFromCandidate(); });
document.addEventListener('change', e => {
  const ctl = e.target.closest && e.target.closest('.al-cfg-row .al-combo[data-combo="method"] [role="combobox"]');
  if (!ctl) return;
  const row = ctl.closest('.al-cfg-row');
  const p = profiles.find(x => x.name === row.dataset.cfgRow);
  if (!p) return;
  const had = !!row.querySelector('.al-cfg-auto');
  const want = p.kind === 'portal' && methodValue(ctl) === 'portal-token';
  if (want !== had) {
    const on = want && (row.dataset.cfgAuto !== undefined ? row.dataset.cfgAuto === 'true' : !!p.auto_renew);
    setRowAutoControl(row, want, on);
  }
  row.dataset.dirty = '1';
  setCfgChip(row);
});
document.addEventListener('focusin', e => {
  if (suppressComboFocus) return;
  const input = e.target.closest && e.target.closest('.al-combo [role="combobox"]');
  if (input) openCombo(input);
});
document.addEventListener('input', e => {
  const input = e.target.closest && e.target.closest('.al-combo [role="combobox"]');
  if (!input || comboKind(input) === 'method') return;
  const parts = comboParts(input); if (!parts) return;
  delete input.dataset.comboAll;
  if (parts.list.hidden) openCombo(input, false);
  else { delete parts.list.dataset.active; renderCombo(input); }
  parts.list.scrollTop = 0;
});
let modalPressId = '';
document.addEventListener('mousedown', e => {
  const t = e.target;
  modalPressId = t.id === 'cfg-add-layer' || t.id === 'cfg-add-help-layer' ? t.id : '';
  if (t.closest && t.closest('.al-combo-opt, .al-combo-toggle')) { e.preventDefault(); return; }
  if (!(t.closest && t.closest('.al-combo'))) closeAllCombos();
});
document.addEventListener('click', e => {
  const t = e.target;
  const toggle = t.closest && t.closest('.al-combo-toggle');
  if (toggle) {
    const combo = toggle.closest('.al-combo'), input = combo && combo.querySelector('[role="combobox"]');
    if (!input) return;
    const parts = comboParts(input);
    if (parts.list.hidden) { openCombo(input); input.focus(); }
    else { input.focus(); closeCombo(input); }
    return;
  }
  const opt = t.closest && t.closest('.al-combo-opt');
  if (opt) {
    const combo = opt.closest('.al-combo'), input = combo && combo.querySelector('[role="combobox"]');
    if (input) selectComboOption(input, opt);
    return;
  }
  const input = t.closest && t.closest('.al-combo [role="combobox"]');
  if (input) { openCombo(input); return; }
  if (!(t.closest && t.closest('.al-combo'))) closeAllCombos();
});
document.addEventListener('keydown', e => {
  const input = e.target.closest && e.target.closest('.al-combo [role="combobox"]');
  if (!input) return;
  const parts = comboParts(input); if (!parts) return;
  const list = parts.list, key = e.key;
  if (key === 'ArrowDown' || key === 'ArrowUp') {
    e.preventDefault();
    if (list.hidden) openCombo(input);
    const opts = [...list.children]; if (!opts.length) return;
    const raw = list.dataset.active, cur = raw === undefined ? -1 : Number(raw);
    const sel = cur < 0 && comboKind(input) !== 'method' ? opts.findIndex(o => o.getAttribute('aria-selected') === 'true') : -1;
    const next = sel >= 0 ? sel : key === 'ArrowDown' ? (cur < 0 ? 0 : (cur + 1) % opts.length)
      : (cur < 0 ? opts.length - 1 : (cur - 1 + opts.length) % opts.length);
    setComboActive(input, next);
    return;
  }
  if (key === 'Enter') {
    if (list.hidden) return;
    e.preventDefault();
    const raw = list.dataset.active, cur = raw === undefined ? -1 : Number(raw);
    const opts = [...list.children];
    if (cur >= 0 && opts[cur]) selectComboOption(input, opts[cur]);
    else { input.focus(); closeCombo(input); }
    return;
  }
  if (key === 'Escape') {
    if (!list.hidden) { e.preventDefault(); closeCombo(input); }
    return;
  }
  if (key === 'Tab') closeCombo(input);
});
document.addEventListener('click', e => act(onClick(e)));
async function onClick(e) {
  if (e.target.id === 'cfg-add-help-layer' && modalPressId === 'cfg-add-help-layer') { modalPressId = ''; closeHelpDialog(); return; }
  if (e.target.id === 'cfg-add-layer' && modalPressId === 'cfg-add-layer') { modalPressId = ''; closeAddModal(); return; }
  const copy = e.target.closest('.al-copy');
  if (copy) {
    const src = $(copy.dataset.copy);
    const text = src ? src.getAttribute('href') : '';
    if (!text) return;
    await copyText(text);
    copy.textContent = 'Copied'; setTimeout(() => { if (copy.isConnected) copy.textContent = 'Copy'; }, 1500);
    return;
  }
  const secretIco = e.target.closest && e.target.closest('.al-tok-cached');
  if (secretIco) { e.preventDefault(); e.stopPropagation(); await copyCachedIcon(secretIco); return; }
  const chip = e.target.closest('#bm,#pbm,#saml-bm,#oauth-bm');
  if (chip) { e.preventDefault(); return; }
  if (e.target.closest('#go-link') && current()) { holdReasons($('error')); waitForSignIn(current()); return; }  // the link itself opens the page
  const openBridge = e.target.closest('[data-open-bridge]');
  if (openBridge) { goView(openBridge.dataset.openBridge); return; }
  const bridgeRow = e.target.closest('[data-bridge-nav]');
  if (bridgeRow) { goView(bridgeRow.dataset.bridgeNav); return; }
  const relayBtn = e.target.closest('[data-relay-action]');
  if (relayBtn) { await relayAction(relayBtn.dataset.relayView, relayBtn.dataset.relayAction); return; }
  const groupHead = e.target.closest('#groups .al-group-head');
  if (groupHead) {
    e.preventDefault();
    const section = groupHead.closest('.al-group'), key = section && section.dataset.group;
    if (!key) return;
    if (colourMenu && colourMenu.key === key) {
      closeColourMenu();
      focusGroupHead(key);
      return;
    }
    const label = groupHead.querySelector('span'), r = groupHead.getBoundingClientRect();
    openColourMenu(key, label ? label.textContent.trim() : key,
      e.clientX || r.left + 8, e.clientY || r.bottom + 2);
    return;
  }
  const acct = e.target.closest('.al-acct');
  if (acct) { selectAccount(acct.dataset.profile); return; }
  const pick = e.target.closest('[data-pick]');
  if (pick) { selectAccount(pick.dataset.pick); return; }
  if (e.target.closest('#nav-config')) { showConfig(); return; }
  const helpLink = e.target.closest('.al-help-link');
  if (helpLink) { openHelpDialog(helpLink.dataset.help, helpLink); return; }
  if (e.target.closest('#cfg-add-help-close')) { closeHelpDialog(); return; }
  if (e.target.closest('#cfg-add-cancel')) { closeAddModal(); return; }
  const addToggle = e.target.closest('#cfg-add-toggle');
  if (addToggle) { await toggleAddConfig(); return; }
  const addSubmit = e.target.closest('#cfg-add-submit');
  if (addSubmit) { await onAddConfig(addSubmit); return; }
  const cfgHead = e.target.closest('.al-cfg-head');
  if (cfgHead) { toggleCfgRow(cfgHead.closest('.al-cfg-row')); return; }
  const renameBtn = e.target.closest('[data-rename]');
  if (renameBtn) { openRename(renameBtn); return; }
  const renameCancel = e.target.closest('[data-rename-cancel]');
  if (renameCancel) { closeRename(renameCancel.closest('.al-cfg-row')); return; }
  const renameConfirm = e.target.closest('[data-rename-confirm]');
  if (renameConfirm) { await onRenameConfirm(renameConfirm); return; }
  const removeBtn = e.target.closest('[data-remove]');
  if (removeBtn) { await onRemoveConfig(removeBtn); return; }
  const save = e.target.closest('[data-save]');
  if (save) { await onSaveConfig(save); return; }
  const cfgSw = e.target.closest('.al-cfg-row .jp-switch');
  if (cfgSw) {
    const row = cfgSw.closest('.al-cfg-row');
    setRowAuto(row, cfgSw.getAttribute('aria-checked') !== 'true');
    row.dataset.cfgAuto = cfgSw.getAttribute('aria-checked');  // the user's choice, until a Save
    row.dataset.dirty = '1';
    setCfgChip(row);
    return;
  }
  if (e.target.closest('#cache')) { await onCacheClick(); return; }
  if (e.target.closest('#copy-secrets')) { await onCopySecrets(); return; }
  if (e.target.closest('#lasting')) { await onLastingClick(); return; }
  if (e.target.closest('#lasting-copy')) { await copyLastingCode(); return; }
  if (e.target.closest('#lasting-cancel')) { await cancelLastingAutoRenew(); return; }
  if (e.target.closest('#go')) { await signIn(); return; }
  if (e.target.closest('#renew-now')) { await onRenewNow(); return; }
  if (e.target.closest('#send')) { sendPaste(); return; }
}
document.addEventListener('contextmenu', e => {
  const head = e.target.closest && e.target.closest('#groups .al-group-head');
  if (!head) return;
  e.preventDefault();
  const section = head.closest('.al-group'), key = section && section.dataset.group;
  if (!key) return;
  if (colourMenu && colourMenu.key === key) {
    placeColourMenu(colourMenu.el, e.clientX, e.clientY);
    return;
  }
  const label = head.querySelector('span');
  openColourMenu(key, label ? label.textContent.trim() : key, e.clientX, e.clientY);
});
document.addEventListener('mousedown', e => {
  const head = e.target.closest && e.target.closest('#groups .al-group-head');
  const section = head && head.closest('.al-group'), key = section && section.dataset.group;
  if (colourMenu && head && key === colourMenu.key) {
    e.preventDefault();
    return;
  }
  if (colourMenu && !colourMenu.el.contains(e.target)) closeColourMenu();
});
document.addEventListener('click', e => {
  const item = e.target.closest && e.target.closest('.al-cmenu-item');
  if (!item || !colourMenu || !colourMenu.el.contains(item)) return;
  const raw = item.dataset.colour;
  chooseGroupColour(colourMenu.key, raw === 'default' ? null : raw);
});
document.addEventListener('focusout', e => {
  if (!colourMenu) return;
  if (colourMenu.el.contains(e.relatedTarget)) return;
  closeColourMenu();
});
document.addEventListener('keydown', e => {
  const secretIco = e.target.closest && e.target.closest('.al-tok-cached');
  if (secretIco && (e.key === 'Enter' || e.key === ' ')) {
    e.preventDefault();
    e.stopPropagation();
    if (!e.repeat) act(copyCachedIcon(secretIco));
    return;
  }
  const head = e.target.closest && e.target.closest('#groups .al-group-head');
  if (head) {
    const section = head.closest('.al-group'), key = section && section.dataset.group;
    const activate = e.key === 'Enter' || e.key === ' ';
    const openKey = e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey);
    if (activate || openKey) {
      e.preventDefault();
      if (!key) return;
      if (colourMenu && colourMenu.key === key) {
        if (activate) { closeColourMenu(); focusGroupHead(key); }
        return;
      }
      const label = head.querySelector('span'), r = head.getBoundingClientRect();
      openColourMenu(key, label ? label.textContent.trim() : key, r.left + 8, r.bottom + 2);
      return;
    }
  }
  if (colourMenu) {
    const items = [...colourMenu.el.querySelectorAll('.al-cmenu-item')];
    const idx = items.indexOf(document.activeElement);
    if (e.key === 'Escape') {
      e.preventDefault();
      const key = colourMenu.key;
      closeColourMenu();
      focusGroupHead(key);
      return;
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!items.length) return;
      const next = e.key === 'ArrowDown' ? (idx < 0 ? 0 : (idx + 1) % items.length)
        : (idx < 0 ? items.length - 1 : (idx - 1 + items.length) % items.length);
      items[next].focus();
      return;
    }
    if (e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      if (items.length) items[e.key === 'Home' ? 0 : items.length - 1].focus();
      return;
    }
    if (e.key === 'Enter' && idx >= 0) {
      e.preventDefault();
      items[idx].click();
      return;
    }
    return;
  }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !e.defaultPrevented && !comboListOpen()) {
    if (helpOpen) { e.preventDefault(); closeHelpDialog(); return; }
    if (addOpen) { e.preventDefault(); closeAddModal(); return; }
  }
  if (e.key === 'Tab') {
    if (helpOpen) trapFocus($('cfg-add-help-dialog'), e);
    else if (addOpen) trapFocus($('cfg-add'), e);
  }
});
const VIEWS = ['chooser', 'aws', 'saml', 'oauth'];
let currentView = 'chooser';
const RELAY_RUN_MODES = ['run-tool', 'run-any'];
const RELAY_OTHER = 'This answer belongs to another sign-in. Sign in again from this page.';
const RELAY_UNREADABLE = 'This address is not complete, or its server name is wrong.';
const RELAY_NO_ANSWER = 'The command does not answer. It may have ended.';
const RELAY_BLOCKED = 'The browser blocked the new tab. Allow pop-ups for this page and click Sign in again.';
function newRelayState() {
  return {state: {}, refusal: '', busy: false, polling: false, known: '', seen: false, hold: null, ended: false, replies: 0, tab: null, tabAddress: '', wait: 0};
}
const RELAY = {saml: newRelayState(), oauth: newRelayState()};
const RELAY_BM_HREF = "javascript:(()=>{const f=n=>document.querySelector('[name='+n+']')?.value||'';const s=f('SAMLResponse');" +
  "const v=s?'SAMLResponse='+encodeURIComponent(s)+'&RelayState='+encodeURIComponent(f('RelayState')):" +
  "/^https?:/.test(location.href)?location.href:performance.getEntriesByType('navigation')[0]?.name||location.href;" +
  "const copy=()=>(async()=>navigator.clipboard.writeText(v))().then(()=>alert('Answer copied - paste it on the Sign-in relay page in the lab'),()=>{" +
  "document.body.innerHTML='<p>Copy this text and paste it on the Sign-in relay page in the lab</p><textarea id=s rows=30 cols=90></textarea>';" +
  "const t=document.getElementById('s');t.value=v;t.select()});" +
  "const o=window.opener;if(!o)return copy();const wait=setTimeout(copy,1000);" +
  "addEventListener('message',function h(e){if(e.source!==o)return;if(e.data==='auth-relay-heard')clearTimeout(wait);" +
  "const r=e.data?.authRelayRefused;if(r){removeEventListener('message',h);alert(r)}});" +
  "o.postMessage({answer:v},'" + location.origin + "')})()";
for (const id of ['saml-bm', 'oauth-bm']) { const a = $(id); if (a) a.href = RELAY_BM_HREF; }

function viewFromUrl() {
  const q = new URLSearchParams(location.search);
  const v = q.get('view');
  if (VIEWS.includes(v)) return v;
  if (q.get('profile')) return 'aws';
  if (location.hash === '#config') return 'aws';
  return 'chooser';
}
function writeViewUrl(view, replace, hash) {
  try {
    const u = new URL(location.href);
    u.searchParams.set('view', view);
    if (hash !== undefined) u.hash = hash;
    const next = u.pathname + u.search + u.hash;
    if (next === location.pathname + location.search + location.hash) return;
    history[replace ? 'replaceState' : 'pushState']({view: view}, '', next);
  } catch (e) {}
}
function relayPollCurrent() {
  if (currentView === 'saml' || currentView === 'oauth') relayPoll(currentView);
  else if (currentView === 'chooser') { relayPoll('saml'); relayPoll('oauth'); }
}
function applyView() {
  $('app').dataset.view = currentView;
  document.body.dataset.view = currentView;
  $('view-chooser').hidden = currentView !== 'chooser';
  $('bridge-views').hidden = currentView === 'chooser';
  $('view-aws').hidden = currentView !== 'aws';
  $('view-saml').hidden = currentView !== 'saml';
  $('view-oauth').hidden = currentView !== 'oauth';
  renderAll();
  relayPollCurrent();
}
function goView(view, opts) {
  opts = opts || {};
  if (!VIEWS.includes(view)) view = 'chooser';
  if (view !== 'aws') configOpen = false;
  if (view === 'aws' && currentView === 'aws' && configOpen && !opts.keepConfig) configOpen = false;
  currentView = view;
  writeViewUrl(view, !!opts.replace, opts.hash === undefined ? '' : opts.hash);
  applyView();
}
function awsStatusText() {
  const ps = grouped(), n = ps.length;
  if (!n) return profiles.length ? 'No configured profiles' : 'No profiles yet';
  const signed = ps.filter(p => stateOf(p, Date.now()).word === 'Signed in').length;
  return n + (n === 1 ? ' profile' : ' profiles') + ', ' + signed + ' signed in';
}
function relaySummary(v) {
  const s = RELAY[v].state || {};
  if (!s.active) return 'No sign-in waiting';
  if (s.result) return s.result;
  const name = s.name ? s.name + ' ' : '';
  if (s.status === 'delivered') return name ? name + 'delivered' : 'Answer delivered';
  if (s.status === 'ready' && RELAY[v].wait) return name ? name + 'waits for the sign-in' : 'Waiting for the sign-in';
  if (s.status === 'ready') return name ? name + 'ready' : 'Ready to sign in';
  if (s.status === 'terminal') return name ? name + 'takes its code in the terminal' : 'Code in the terminal';
  return name ? name + 'waiting' : 'Waiting for a sign-in address';
}
function updateChooser() {
  const a = $('chooser-status-aws'); if (a) a.textContent = awsStatusText();
  const s = $('chooser-status-saml'); if (s) s.textContent = relaySummary('saml');
  const o = $('chooser-status-oauth'); if (o) o.textContent = relaySummary('oauth');
}
function relayDelivered(s, refusal) {
  return !!(s && s.status === 'delivered' && !(s.result || '') && !refusal);
}
function relayStatusText(s, refusal, ended, waiting) {
  s = s || {};
  const result = s.result || '';
  if (relayDelivered(s, refusal)) {
    const took = RELAY_RUN_MODES.includes(s.mode) ? ', and the program took it' : '';
    return `Answer delivered${took}. Continue in the terminal.` + (ended ? ' The command has ended.' : '');
  }
  if (ended) return `${result} The command has ended. The terminal shows the result. If the sign-in failed, start the command again.`.trim();
  if (refusal || result) return refusal || result;  // result holds the engine provider error "The sign-in provider refused: ..." or delivery note
  const address = s.address || '';
  if (!address) return 'Waiting for a sign-in address.';
  let host;
  try { host = new URL(address).host; } catch (e) { return RELAY_UNREADABLE; }
  if (s.status === 'terminal') return `This sign-in does not return to the lab. Sign in at ${host}, copy the code it shows and paste it in the terminal.`;
  if (waiting) return `Waiting for the sign-in at ${host}. Then send the answer as described below. Keep this page open.`;
  return `Ready. Sign in at ${host}, then send the answer as described below. Keep this page open.`;
}
function relaySetWait(v, on) {  // the status only: the command keeps its own wait
  const R = RELAY[v];
  clearTimeout(R.wait);
  R.wait = on ? setTimeout(() => relaySetWait(v, false), SIGNIN_ABANDON_MS) : 0;
  relayDraw(v);
  updateChooser();
}
function relayDraw(v) {
  const R = RELAY[v], s = R.state || {};
  const line = $(v + '-status'), span = $(v + '-status-text');
  if (!line || !span) return;
  const text = relayStatusText(s, R.refusal, R.ended, R.wait);
  const old = span.textContent;
  if (text !== old) text.startsWith(old) ? span.append(text.slice(old.length)) : span.textContent = text;
  const delivered = relayDelivered(s, R.refusal);
  line.classList.toggle('is-error', !!(s.result || (R.refusal && !delivered)));
  line.classList.toggle('is-ok', delivered);
  line.classList.toggle('is-busy', !!R.wait && !R.refusal);
  const mark = $(v + '-delivered'); if (mark) mark.hidden = !delivered;
  for (const id of [v + '-sign-in', v + '-deliver', v + '-reset']) {
    const b = $(id); if (b) b.disabled = R.busy;
  }
  const reset = $(v + '-reset');
  if (reset) reset.hidden = !RELAY_RUN_MODES.includes(s.mode);
}
function relayRender(v, s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return;
  const R = RELAY[v];
  const wasActive = !!(R.seen && R.state && R.state.active);
  if (!s.active && s.status === 'waiting' && !s.address && R.hold && R.hold.kind === s.kind) {
    s = Object.assign({}, R.hold, {active: false});
  } else if (s.status === 'delivered' && !(s.result || '')) {
    R.hold = (s.mode === 'saml' || s.mode === 'oauth') ? s : null;
  } else {
    R.hold = null;
  }
  if (R.hold) R.ended = false;
  else if (!s.active && wasActive) R.ended = true;
  else if (s.active) R.ended = false;
  const field = $(v + '-address'), answer = $(v + '-answer');
  if (R.seen && s.resets !== R.state.resets) {
    if (field) field.value = '';
    if (answer) answer.value = '';
    R.known = ''; R.refusal = '';
  }
  if (s.status !== 'ready' || s.address !== R.known || s.token !== R.state.token) { clearTimeout(R.wait); R.wait = 0; }
  if (s.address !== R.known || s.status !== (R.state && R.state.status)) R.refusal = '';
  if (s.address !== R.known) {
    if (field && (!field.value.trim() || field.value === R.known)) field.value = s.address || '';
    R.known = s.address || '';
  }
  if (field) field.readOnly = !RELAY_RUN_MODES.includes(s.mode);
  R.state = s; R.seen = true;
  relayDraw(v);
  updateChooser();
}
async function relayPoll(v) {
  const R = RELAY[v];
  if (!R || R.polling) return;
  const before = R.replies;
  R.polling = true;
  try {
    const r = await authFetch('relay-state?view=' + v, {cache: 'no-store'});
    const s = await r.json();
    if (R.replies === before && !R.busy) relayRender(v, s);
  } catch (e) {
    // authFetch shows the terse route error line; the last state stays on screen
  } finally { R.polling = false; }
}
async function relaySend(v, action, text) {
  const R = RELAY[v];
  R.refusal = ''; R.busy = true; relayDraw(v);
  const token = (R.state && R.state.token) || '';
  try {
    const body = action === 'relay-reset' ? {view: v} : {view: v, text: text};
    const {r, j: s} = await postJson(action, body, {'X-Auth-Relay-Token': token}, RELAY_NO_ANSWER);
    R.replies++;
    if (s.error || !r.ok) { R.refusal = s.error || ('HTTP ' + r.status); R.busy = false; relayDraw(v); return null; }
    R.busy = false; relayRender(v, s);
    return s;
  } catch (e) {
    R.refusal = String(e); R.busy = false; relayDraw(v);
    return null;
  }
}
async function relayAction(v, action) {
  const R = RELAY[v];
  if (!R) return;
  if (action === 'sign-in') {
    relaySetWait(v, false);  // a refused or blocked click shows no wait of an earlier one
    const field = $(v + '-address'), text = field ? field.value : '';
    let ok = true;
    try { new URL(text.replace(/\s/g, '')); } catch (e) { ok = false; }
    if (!ok) { if (field) field.value = R.known || ''; R.refusal = RELAY_UNREADABLE; relayDraw(v); return; }
    const opened = window.open('', '_blank');  // opened in the click, else the browser can block it
    const taken = await relaySend(v, 'relay-sign-in', text);
    if (field && field.value === text) field.value = R.known;
    if (!taken) { try { if (opened) opened.close(); } catch (e) {} return; }
    const url = taken.address || R.known;
    if (opened) {
      try { opened.location = url; } catch (e) {}
      R.tab = opened; R.tabAddress = url;
      if (taken.status === 'ready') relaySetWait(v, true);
    } else { R.refusal = RELAY_BLOCKED; relayDraw(v); }
    return;
  }
  if (action === 'deliver') {
    const field = $(v + '-answer'), text = field ? field.value : '';
    await relaySend(v, 'relay-answer', text);
    if (field && field.value === text) field.value = '';
    return;
  }
  if (action === 'reset') await relaySend(v, 'relay-reset', '');
}
function relayTick() {
  relayPollCurrent();
  setTimeout(relayTick, 1000);
}
function renderOpenView() {  // a render the user did not start: the open view, its banners and an open colour menu stay
  renderSidebar();
  if (currentView === 'aws') {
    if (configOpen) refreshCombos();
    else if (selected) renderMaster();
    else renderDashboard();
  }
}
setInterval(async () => {  // the server renews on its own: show the new end time
  const err = () => $(configOpen ? 'cfg-error' : 'error');  // the dashboard has no banner
  try {
    await loadProfiles();
    renderOpenView();
    const b = err(), stays = r => !r.reload;
    if (b && b.held) b.held = b.held.filter(stays);
    if (b && !reasonsOf(b).every(stays)) setReasons(b, reasonsOf(b).filter(stays));  // the reasons of failed reloads go
  } catch (e) {
    renderOpenView();  // a failed load is drawn too: an open empty dashboard shows 'Profiles could not be loaded'
    const b = err();
    if (b && b.hidden) { setReasons(b, [{text: String(e).replace(/\s+/g, ' '), reload: true}]); b.scrollIntoView({block: 'nearest'}); }
  }
}, 30000);
async function init() {
  currentView = viewFromUrl();
  let why = '';
  try { await loadProfiles({colours: true}); } catch (e) { profiles = []; why = String(e); }
  const qp = new URLSearchParams(location.search).get('profile');
  if (location.hash === '#config') { currentView = 'aws'; configOpen = true; selected = null; const c = await loadCandidates(); why = why || c; }
  else if (qp && profiles.some(p => p.name === qp)) { selected = qp; if (!new URLSearchParams(location.search).get('view')) currentView = 'aws'; }
  applyView();
  showCandidatesError(why);
  if (window.opener) window.opener.postMessage({ready: true}, '*');  // carries no secret; the portal bookmark waits for it
  relayTick();
}
window.addEventListener('resize', fitTiles);
addEventListener('popstate', () => {
  currentView = viewFromUrl();
  configOpen = currentView === 'aws' && location.hash === '#config';
  if (configOpen) loadCandidates().then(why => { renderAll(); showCandidatesError(why); });
  else applyView();
});
// The lab tab's sandbox would also hold the sign-in tab, and browsers refuse a page with an opener policy in it.
const box = window.frameElement?.sandbox;
if (box?.length && !box.contains('allow-popups-to-escape-sandbox')) { box.add('allow-popups-to-escape-sandbox'); location.reload(); }
else init();
</script></body></html>
""".replace("__PORTAL_RE__", json.dumps(PORTAL_RE)).replace("__AWS_REGIONS__", json.dumps(list(AWS_REGIONS))).replace("__GROUP_COLOURS__", json.dumps(list(GROUP_COLOURS))).replace("__RENEW_AHEAD_MS__", str(AHEAD * 1000)).replace("__LOCALE__", LOCALE)
