# SPDX-License-Identifier: Apache-2.0
"""The static shell: one self-contained HTML page (inline CSS, no script, no CDN) plus
``status.json``, both rendered from the status document alone (``homelabnext.status.views``).

Layout: a left menu (every view of ``views.yml``, external entries marked and linked out) and a
main area holding one section per panel view.  Switching views needs no JavaScript: each menu
entry is an ``#view-<id>`` anchor and CSS ``:target`` shows that section; with no fragment the
main view shows.  Every value is HTML-escaped.  Same document in, same bytes out.

Logical links (``svc:x``, ``cap:x``, ``inv:X-01``, ``status:x``) are shown as text with the page
they resolve to linked through ``docs_base`` (default ``docs``, a path relative to where the page
is served): the hub links to the documentation and to the approval path, it never acts.
"""

from __future__ import annotations

import base64
import hashlib
import html
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import webapp
from .views import GENERATED_PANELS, PAGE_PANELS, dumps, public_status

_CSS = """
:root{color-scheme:dark;--bg:#09090b;--panel:#0e0e11;--ink:#fafafa;--mute:#a1a1aa;--line:#27272a;
--ok:#4ade80;--warn:#facc15;--fail:#f87171;--unknown:#a1a1aa;--stale:#b692f6;--link:#7dd3fc}
:root{--ap-crit:#f87171;--ap-high:#fb923c;--ap-med:#facc15;--ap-low:#4ade80;--ap-amber:#fbbf24;
--ap-note:#fde68a;--ap-prop:#7dd3fc;--ap-done:#b692f6;--ap-esc:#f472b6;--ap-sup:#22d3ee;--ap-act:#a5b4fc;--vd-lite:#d9f99d}
a{color:var(--link)}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,sans-serif;background:var(--bg);
color:var(--ink);display:flex;min-height:100vh}
nav{width:15rem;flex:none;background:var(--panel);border-right:1px solid var(--line);padding:1rem}
nav h1{font-size:1.05rem;margin:0 0 .25rem}nav p{margin:0 0 1rem;color:var(--mute);font-size:.8rem}
nav a{display:block;padding:.35rem .5rem;border-radius:.3rem;color:inherit;text-decoration:none}
nav a:hover{background:var(--bg)}nav .ext::after{content:" \\2197";color:var(--mute)}
nav .off{color:var(--mute);padding:.35rem .5rem;display:block}
main{flex:1;padding:1.25rem 1.5rem;min-width:0;overflow-wrap:break-word}
.view{display:none}.view:target{display:block}.view.main{display:block}
.view:target~.view.main{display:none}
h2{margin:0 0 1rem;font-size:1.25rem}
.green{font-size:2.2rem;font-weight:600;color:var(--ok)}.muted{color:var(--mute)}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(14rem,1fr));gap:.75rem}
.tile{background:var(--panel);border:1px solid var(--line);border-left:.35rem solid var(--unknown);
border-radius:.4rem;padding:.6rem .75rem}
.tile h3{margin:0 0 .25rem;font-size:1rem}.tile ul{margin:.4rem 0 0;padding-left:1rem;font-size:.85rem}
table{border-collapse:collapse;width:100%;background:var(--panel);font-size:.88rem}
th,td{border-bottom:1px solid var(--line);padding:.4rem .5rem;text-align:left;vertical-align:top}
.s{font-weight:600;text-transform:uppercase;font-size:.75rem;letter-spacing:.03em}
.ok{color:var(--ok);border-left-color:var(--ok)}.warn{color:var(--warn);border-left-color:var(--warn)}
.fail{color:var(--fail);border-left-color:var(--fail)}
.unknown{color:var(--unknown);border-left-color:var(--unknown)}
.stale{color:var(--stale);border-left-color:var(--stale)}
.lead{font-size:1.05rem;margin:0 0 .75rem}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,21rem),1fr));gap:0 .75rem;align-items:start}
.mh{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:.15rem .6rem}
.what{color:var(--mute);font-size:.88rem}.why{margin:.35rem 0;padding-left:1rem;font-size:.88rem;overflow-wrap:anywhere}
.full{display:block}.why li{margin:.35rem 0}.why .meta{color:var(--mute);font-size:.78rem}
.facts{margin:.5rem 0;display:grid;grid-template-columns:max-content 1fr;gap:.3rem .8rem}
.hlist{overflow-wrap:anywhere}.facts dt{color:var(--mute)}.facts dd{margin:0;overflow-wrap:anywhere;min-width:0}
.tile.ok,.tile.warn,.tile.fail,.tile.unknown,.tile.stale{color:inherit}
code{font-size:.85em}
.md h1,.md h2,.md h3,.md h4{margin:.9rem 0 .3rem;font-size:1rem}.md h1{font-size:1.1rem}
.md p,.md ul,.md ol,.md blockquote,.md table{margin:.4rem 0}.md ul,.md ol{padding-left:1.4rem}
.md blockquote{border-left:.25rem solid var(--line);padding-left:.7rem;color:var(--mute)}
.md :not(pre)>code{background:var(--bg);border:1px solid var(--line);border-radius:.25rem;
padding:0 .25rem}.md table{width:auto}.md hr{border:0;border-top:1px solid var(--line)}
.fm{width:auto;margin:.3rem 0 .6rem}.fm th{color:var(--mute);font-weight:500;white-space:nowrap}
.raw{margin:.5rem 0}.raw summary{color:var(--mute);font-size:.85rem}
button{background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:.3rem;
padding:.3rem .8rem;font:inherit;cursor:pointer}button:hover{border-color:var(--mute)}
input{background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:.3rem;
padding:.25rem .4rem;font:inherit}
nav .grp{margin:.9rem 0 .2rem;padding:0 .5rem;color:var(--mute);font-size:.75rem;
text-transform:uppercase;letter-spacing:.04em}
.chips{margin:0 0 .75rem;font-size:.85rem}.chips a,.chips b{display:inline-block;margin:0 .3rem .3rem 0;
padding:.1rem .5rem;border:1px solid var(--line);border-radius:1rem;color:inherit;text-decoration:none}
.chips b{background:var(--panel)}.pane+.pane{margin-top:.75rem}summary{cursor:pointer}.split{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);
gap:1rem}.pane{background:var(--panel);border:1px solid var(--line);border-radius:.4rem;padding:.6rem .75rem;
min-width:0}dl{display:grid;grid-template-columns:max-content 1fr;gap:.2rem .75rem;margin:0}
dt{color:var(--mute)}dd{margin:0;overflow-wrap:anywhere}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);border:1px solid var(--line);
padding:.5rem;border-radius:.3rem;font-size:.82rem;max-height:30rem;overflow:auto}
.working{color:var(--ok)}.waiting{color:var(--warn)}.stuck{color:var(--stale)}.errored{color:var(--fail)}
.done{color:var(--mute)}.private{border-left:.35rem solid var(--fail);padding-left:.6rem}
.mapwrap{overflow-x:auto;margin:0 0 1rem}.map{display:block;max-width:none;font:12px system-ui,sans-serif}
.map text{fill:var(--ink)}.map .sub,.map .lbl{fill:var(--mute)}
.map .bx{fill:var(--panel);stroke:var(--line)}.map .band{fill:var(--bg);stroke:var(--line)}
.map .zone .bx,.map .transport .bx{stroke:var(--stale);stroke-width:1.5}
.map .unknown .bx,.map .muted .bx{stroke-dasharray:4 3}.map .muted text{fill:var(--mute)}
.map .edge{fill:none;stroke:var(--mute);stroke-width:1.3}.map .edge.dash{stroke-dasharray:5 4}
.map .head{fill:var(--mute)}.map .allow .bx{fill:var(--ok);fill-opacity:.18;stroke:var(--ok)}
.map .deny text,.map .self text{fill:var(--mute)}.map .other .bx{stroke:var(--warn)}
.map .adapter .bx{stroke:var(--ok)}.map .fake .bx{stroke-dasharray:4 3}
.map .track{fill:var(--bg);stroke:var(--line)}.map .f-pass{fill:var(--ok)}
.map .f-fail{fill:var(--fail)}.map .f-error{fill:var(--warn)}.map .f-skip{fill:var(--stale)}
.map .f-untested{fill:var(--unknown);fill-opacity:.35}
.maptable{margin:0 0 1.25rem}.maptable caption{text-align:left;font-weight:600;padding:.3rem 0}
.aps{border:1px solid rgba(251,191,36,.4);background:rgba(251,191,36,.06);border-radius:.5rem;
margin:0 0 1rem}.aps>.tools{padding:.5rem 1rem 0}.aps>.muted{padding:0 1rem}
.aps-h{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;padding:.6rem 1rem;
border-bottom:1px solid rgba(251,191,36,.2)}.aps-h b{color:var(--ap-amber);font-size:1rem}
.cnt{color:var(--ap-amber);background:rgba(251,191,36,.2);border-radius:1rem;padding:0 .55rem;
font-size:.8rem;font-weight:600}.aps-h .sp{flex:1}
.aps .pane{background:transparent;border:0;border-top:1px solid var(--line);border-radius:0;
padding:0}.aps .pane:first-of-type{border-top:0}.aps .pane+.pane{margin-top:0}
.ap{border-left:.35rem solid var(--line);padding:.7rem 1rem}
.ap.r-critical{border-left-color:var(--ap-crit)}.ap.r-high{border-left-color:var(--ap-high)}
.ap.r-medium{border-left-color:var(--ap-med)}.ap.r-low{border-left-color:var(--ap-low)}
.ap summary{list-style:none;cursor:pointer}.ap summary::-webkit-details-marker{display:none}
.ap summary::before{content:"\\25B8 ";color:var(--mute)}.ap details[open]>summary::before{content:"\\25BE "}
.ap>details:first-child:not([open])~.aptext{display:none}.aptext{margin-top:.6rem}
.ap .t{font-weight:600;overflow-wrap:anywhere}.ap .sm{font-style:italic;color:var(--ap-note);
margin-top:.15rem;font-size:.88rem;overflow-wrap:anywhere}
.ap .meta{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem .6rem;margin-top:.3rem;
color:var(--mute);font-size:.82rem}.ap .meta code{font-size:.78rem;overflow-wrap:anywhere}
.age-1{color:var(--ap-med)}.age-3{color:var(--ap-crit)}
.bd{display:inline-block;border:1px solid transparent;border-radius:.25rem;padding:0 .4rem;
font-size:.75rem;font-weight:600}
.sev-critical{color:var(--ap-crit);background:rgba(248,113,113,.2);border-color:rgba(248,113,113,.5)}
.sev-high{color:var(--ap-high);background:rgba(251,146,60,.18);border-color:rgba(251,146,60,.45)}
.sev-medium{color:var(--ap-med);background:rgba(250,204,21,.15);border-color:rgba(250,204,21,.4)}
.sev-low{color:var(--ap-low);background:rgba(74,222,128,.15);border-color:rgba(74,222,128,.4)}
.sev-none{color:var(--mute);background:rgba(161,161,170,.12);border-color:var(--line)}
.sev-info{color:var(--mute);background:rgba(161,161,170,.12);border-color:var(--mute)}
.kind-prop{color:var(--ap-prop);background:rgba(125,211,252,.14);border-color:rgba(125,211,252,.4)}
.kind-done{color:var(--ap-done);background:rgba(182,146,246,.16);border-color:rgba(182,146,246,.45)}
.kind-esc{color:var(--ap-esc);background:rgba(244,114,182,.15);border-color:rgba(244,114,182,.4)}
.kind-sup{color:var(--ap-sup);background:rgba(34,211,238,.14);border-color:rgba(34,211,238,.4)}
.kind-act{color:var(--ap-act);background:rgba(165,180,252,.15);border-color:rgba(165,180,252,.4)}
.agent{color:var(--ink);background:rgba(161,161,170,.12);border-color:var(--line)}
.gr-ok{color:var(--ap-low);background:rgba(74,222,128,.15);border-color:rgba(74,222,128,.4)}
.gr-bad{color:var(--ap-high);background:rgba(251,146,60,.18);border-color:rgba(251,146,60,.45)}
.vd-ok{color:var(--ap-low);background:rgba(74,222,128,.28);border-color:rgba(74,222,128,.7)}
.vd-caveat{color:var(--vd-lite);background:rgba(190,242,100,.1);border-color:rgba(190,242,100,.45)}
.vd-bad{color:var(--ap-crit);background:rgba(248,113,113,.2);border-color:rgba(248,113,113,.5)}
.vd-sky{color:var(--ap-prop);background:rgba(125,211,252,.14);border-color:rgba(125,211,252,.4)}
.vd-stale{color:var(--ap-med);background:rgba(250,204,21,.15);border-color:rgba(250,204,21,.4)}
.vd-warn{color:var(--ap-high);background:rgba(251,146,60,.18);border-color:rgba(251,146,60,.45)}
/* the validator's response pane wears its ruling's colour (a faint tint and a solid edge), so it
   never reads like the proposal below it; text stays --ink */
.review{border:1px solid var(--line);border-left-width:.3rem;border-radius:.3rem;padding:.2rem .6rem;margin:.3rem 0 .5rem}
.rv-ok{background:rgba(74,222,128,.09);border-color:rgba(74,222,128,.7)}
.rv-caveat{background:rgba(190,242,100,.07);border-color:rgba(190,242,100,.6)}
.rv-bad{background:rgba(248,113,113,.1);border-color:rgba(248,113,113,.7)}
.rv-sky{background:rgba(125,211,252,.08);border-color:rgba(125,211,252,.6)}
.rv-stale{background:rgba(250,204,21,.08);border-color:rgba(250,204,21,.6)}
.rv-warn{background:rgba(251,146,60,.09);border-color:rgba(251,146,60,.65)}
.rv-none{border-style:dashed;border-color:var(--mute)}
.prop-h{margin:.4rem 0 .1rem;font-size:.8rem;text-transform:uppercase;letter-spacing:.04em}
.ap .rid{opacity:.7;font-size:.7rem}
.unval{color:var(--mute);border:1px dashed var(--line);border-radius:.25rem;padding:0 .4rem;
font-size:.75rem}.armed{color:var(--ap-low);background:rgba(74,222,128,.15);
border-color:rgba(74,222,128,.4)}
.flt{display:flex;flex-wrap:wrap;align-items:baseline;gap:.2rem .5rem;margin:0 0 .35rem;
font-size:.85rem}.flt>span{color:var(--mute);min-width:3.6rem}.flt .chips{margin:0}
.chips a.sev-critical,.chips a.sev-high,.chips a.sev-medium,.chips a.sev-low,.chips a.kind-prop,
.chips a.kind-done,.chips a.kind-esc,.chips a.kind-sup,.chips a.kind-act{border-color:currentColor}
.chips b.on{border-color:var(--ink);color:var(--ink)}
.act{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin-top:.55rem}
.act input[type=text]{flex:1 1 14rem;min-width:0;min-height:2.4rem}
.act .btns{display:flex;gap:.5rem}
.btn{min-height:2.4rem;padding:.35rem 1rem;font-weight:600}
a.btn{display:inline-flex;align-items:center;background:var(--panel);color:var(--ink);
border:1px solid var(--line);border-radius:.3rem;text-decoration:none}a.btn:hover{border-color:var(--mute)}
.btn.approve{color:var(--ap-low);background:rgba(74,222,128,.15);border-color:rgba(74,222,128,.4)}
.btn.deny{color:var(--ap-crit);background:rgba(248,113,113,.1);border-color:rgba(248,113,113,.4)}
.ap .body{margin-top:.6rem;padding:.4rem .75rem;background:var(--bg);border-radius:.3rem;
max-height:34rem;overflow:auto}.tblwrap{overflow-x:auto}
.md.lit{font-family:inherit;margin:.4rem 0;padding:0;border:0;background:none}
.lit code{font-family:ui-monospace,monospace}.lit .mk{color:var(--mute)}.lit .lh{font-size:1.05rem}
.ap .lit,.ap pre,.ap .nm,.ap .xp code,.ap dd code{direction:ltr;unicode-bidi:isolate-override}
.ap .nm,.ap dd code{white-space:pre-wrap}.ap .t,.ap .sm,.ap .bd{unicode-bidi:isolate}
.ap .xp{margin:.25rem 0;white-space:pre-wrap;overflow-wrap:anywhere}
.ap .xmiss{color:var(--ap-crit);font-weight:600;overflow-wrap:anywhere}
.ap .hid{border:1px solid var(--ap-crit);color:var(--ap-crit);border-radius:.2rem;font-size:.75em;padding:0 .15rem}
.dec-approve{color:var(--ap-low)}.dec-deny{color:var(--ap-crit)}
.broker{margin-top:.5rem;padding:.4rem .6rem;border:1px solid var(--line);border-left-width:.3rem;
border-radius:.3rem;font-size:.88rem;overflow-wrap:anywhere}.broker p{margin:0}
.broker ul{margin:.2rem 0 0;padding-left:1.1rem}.bwhy{margin-top:.2rem}.bclaim{color:var(--mute);font-size:.78rem}
.b-critical{border-left-color:var(--ap-crit)}.b-high{border-left-color:var(--ap-high)}
.b-medium{border-left-color:var(--ap-med)}.b-low{border-left-color:var(--ap-low)}
.state{margin-top:.55rem;padding:.5rem .75rem;border-radius:.3rem;background:var(--bg);
border-left:3px solid var(--mute)}.st-approved{border-left-color:var(--ap-low)}
.st-applied{border-left-color:var(--ap-low)}.st-denied{border-left-color:var(--ap-crit)}
.fb{margin:.5rem 0 0}.fb.bad{color:var(--ap-crit)}.flash{border-left:3px solid var(--ap-low);
padding:.4rem .75rem}.gone{margin:.5rem 0}
.editbox{margin-top:.55rem}.editbox>summary{display:inline-block;cursor:pointer}
.edit{display:flex;flex-direction:column;gap:.5rem;margin-top:.5rem}
.edit textarea{display:block;width:100%;box-sizing:border-box;min-height:12rem;margin-top:.25rem;
font:inherit;font-family:ui-monospace,monospace;font-size:.9rem}
.edit input[type=text]{min-height:2.4rem}
.answer{background:var(--panel);border:1px solid var(--line);border-radius:.5rem;padding:.6rem .8rem;margin:0 0 .75rem}
.answer div{margin:.15rem 0}.answer i{color:var(--mute);font-style:normal;display:inline-block;min-width:8rem}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(11rem,1fr));gap:.6rem;margin:0 0 .75rem}
.stat{display:block;background:var(--panel);border:1px solid var(--line);border-left:.35rem solid var(--unknown);
border-radius:.4rem;padding:.5rem .7rem;text-decoration:none}
.stat.ok,.stat.warn,.stat.fail,.stat.unknown,.stat.stale{color:inherit}
.stat b{display:block;font-size:1.5rem}.stat span{display:block;color:var(--mute);font-size:.8rem}
.search{display:flex;flex-wrap:wrap;gap:.5rem;margin:0 0 .6rem}.search input[type=search]{flex:1 1 16rem;min-height:2.2rem}
.board{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(17rem,1fr);gap:.75rem;overflow-x:auto;align-items:start}
.kcol{background:var(--panel);border:1px solid var(--line);border-top:.25rem solid var(--unknown);border-radius:.5rem;
padding:.5rem;min-width:0}.kcol>h3{margin:0 0 .2rem;font-size:.85rem;text-transform:uppercase;letter-spacing:.04em;
display:flex;justify-content:space-between;align-items:center}
.c-blocked{border-top-color:var(--fail)}.c-todo{border-top-color:var(--warn)}.c-progress{border-top-color:var(--link)}
.c-partial{border-top-color:var(--ok)}.c-rfi{border-top-color:var(--stale)}
.kc{background:var(--bg);border:1px solid var(--line);border-left:.25rem solid var(--unknown);border-radius:.4rem;
padding:.45rem .55rem;margin-top:.5rem;font-size:.88rem;overflow-wrap:anywhere}
.c-blocked .kc{border-left-color:var(--fail)}.c-todo .kc{border-left-color:var(--warn)}
.c-progress .kc{border-left-color:var(--link)}.c-partial .kc{border-left-color:var(--ok)}.c-rfi .kc{border-left-color:var(--stale)}
.kc.parked,.dim{opacity:.6}.kc .t{font-weight:600}.kc .meta{display:flex;flex-wrap:wrap;gap:.3rem;margin-top:.3rem;
font-size:.75rem;color:var(--mute)}.kc progress{display:block;width:100%;height:.45rem;margin:.3rem 0 .15rem}
.kid{font-family:ui-monospace,monospace;font-size:.72rem;color:var(--ok);border:1px solid var(--line);border-radius:.25rem;
padding:0 .35rem;margin-right:.3rem;text-decoration:none}
.steps{list-style:none;padding:0;margin:.3rem 0 0;font-size:.82rem}.steps .d{color:var(--mute)}
.pgrid{display:grid;gap:.4rem;margin:0 0 .9rem}
.prow{display:grid;grid-template-columns:minmax(10rem,16rem) minmax(0,1fr);gap:.6rem;align-items:start;background:var(--panel);
border:1px solid var(--line);border-left:.35rem solid var(--unknown);border-radius:.4rem;padding:.4rem .6rem;color:inherit}
.prow.ok{border-left-color:var(--ok)}.prow.warn{border-left-color:var(--warn)}.prow.fail{border-left-color:var(--fail)}
.prow>div:first-child a{color:inherit;text-decoration:none}
.rsteps{padding-left:1.4rem}.rsteps li{margin:.25rem 0}
.hudp{display:block}.hudp nav{width:auto;border-right:0;border-bottom:1px solid var(--line);display:flex;
flex-wrap:wrap;gap:.25rem .5rem;align-items:center;padding:.5rem .9rem}.hudp nav h1{margin:0 .5rem 0 0}
.hudp nav p{margin:0 .75rem 0 0}.hudp nav a{display:inline-block}.hudp nav .grp{margin:0}.hudp main{padding:.75rem .9rem}
.hrail{display:grid;grid-template-columns:repeat(8,minmax(0,1fr));gap:.5rem;margin:0 0 .75rem}
.hchip{display:block;background:var(--panel);border:1px solid var(--line);border-left:.3rem solid var(--unknown);
border-radius:.5rem;padding:.5rem .55rem;min-width:0;text-decoration:none}
.hchip.ok,.hchip.warn,.hchip.fail,.hchip.unknown,.hchip.stale{color:inherit}
.hchip h4{margin:0;font-size:.78rem;color:var(--mute);display:flex;flex-wrap:wrap;justify-content:space-between;gap:.25rem}
.hchip .v{font-size:.8rem;font-weight:600;line-height:1.35;margin:.2rem 0;overflow-wrap:anywhere}
.hchip .l{font-size:.72rem;color:var(--mute)}
.hcols{display:grid;grid-template-columns:17rem minmax(0,1fr) 20rem;gap:.75rem}
.hcols>div{min-width:0}.hcols h3{margin:0 0 .5rem;font-size:.78rem;letter-spacing:.08em;color:var(--mute);
text-transform:uppercase}.hcols h3:not(:first-child){margin-top:1rem}
.hlane{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,20rem),1fr));gap:0 .6rem}
.hcard,.cpc{display:block;background:var(--panel);border:1px solid var(--line);border-left:.3rem solid var(--unknown);
border-radius:.6rem;padding:.65rem .75rem;margin:0 0 .6rem;text-decoration:none}
.hcard.ok,.hcard.warn,.hcard.fail,.hcard.unknown,.hcard.stale,.cpc.ok,.cpc.warn,.cpc.fail,.cpc.unknown,.cpc.stale{color:inherit}
.hcard p,.cpc p{margin:.25rem 0;overflow-wrap:anywhere}.hcard .t{display:block;font-size:.95rem;overflow-wrap:anywhere}
.hcard .k,.cpc .h{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.25rem;font-size:.72rem;
letter-spacing:.07em;text-transform:uppercase;color:var(--mute)}.cpc .h i{font-style:normal}
.hcard .meta{color:var(--mute);font-size:.78rem}.hcard details{margin-top:.35rem;font-size:.8rem;color:var(--mute)}
.hcard.bc{padding:0}.hcard.bc>summary{display:block;min-height:44px;padding:.65rem .75rem;list-style:none}
.hcard.bc>summary::-webkit-details-marker{display:none}.hcard.bc .l{display:block;margin:.25rem 0;overflow-wrap:anywhere}
.hcard.bc>summary::after{content:"\\25B8  Show the alerts";display:block;color:var(--link);font-size:.85rem}
.hcard.bc[open]>summary::after{content:"\\25BE  Hide the alerts"}
.hcard.bc .als{padding:0 .75rem .65rem;user-select:text}
.hcard.bc .al{border-top:1px solid var(--line);padding-top:.35rem}.hcard.bc .al span{display:block}
.hcard.ok,.cpc.ok,.hchip.ok{border-left-color:var(--ok)}.hcard.warn,.cpc.warn,.hchip.warn{border-left-color:var(--warn)}
.hcard.fail,.cpc.fail,.hchip.fail{border-left-color:var(--fail)}.hcard.stale,.cpc.stale,.hchip.stale{border-left-color:var(--stale)}
.cpc:hover,.hchip:hover,.stn:hover b{text-decoration:underline}
.calm{color:var(--mute);padding:.8rem;border:1px dashed var(--line);border-radius:.6rem;margin:0 0 .6rem}
.lrow{display:grid;grid-template-columns:7.5rem minmax(0,1fr);gap:.5rem;align-items:start;padding:.7rem 0;
border-top:1px solid var(--line)}.lrow:first-child{border-top:0}
.lname{font-weight:650}.lname small{display:block;color:var(--mute);font-weight:400}
.track{display:flex;position:relative}.track:before{content:"";position:absolute;left:5%;right:5%;top:.55rem;
height:.25rem;border-radius:.15rem;background:var(--line)}
.stn{flex:1;text-align:center;position:relative;min-width:0;padding:0 .2rem;color:inherit;text-decoration:none}
.stn b{display:block;font-size:.8rem}.stn span{display:block;font-size:.72rem;color:var(--mute);overflow-wrap:anywhere}
.dot{display:block;width:1.2rem;height:1.2rem;border-radius:50%;margin:0 auto .25rem;border:.18rem solid var(--bg);
background:var(--ok);position:relative;z-index:1;font-size:.7rem;line-height:.85rem;color:var(--bg);font-weight:700}
.dot.warn{background:var(--warn);border-radius:.2rem}.dot.fail{background:var(--fail);border-radius:0}
.dot.unknown{background:var(--unknown)}.dot.stale{background:var(--stale)}
.rj{margin:.6rem 0 .2rem;padding-top:.5rem;border-top:1px solid var(--line);font-size:.78rem;
letter-spacing:.07em;text-transform:uppercase;color:var(--mute)}
.live{margin:.25rem 0 0;padding-left:1.1rem;font-size:.8rem;color:var(--mute)}
details.row{border-top:1px solid var(--line)}details.row>summary{padding:.5rem .25rem;overflow-wrap:anywhere}
details.row>summary .rw{display:block;color:var(--mute);font-size:.8rem;padding-left:1.1rem}
details.row .body{padding:.1rem .25rem .6rem 1.2rem;font-size:.85rem;color:var(--mute)}
.hmore{font-size:.85rem}.hlist .lead{font-size:1.05rem;margin:.25rem 0 .5rem}
.hpin{background:var(--panel);border:1px solid var(--line);border-left:.3rem solid var(--unknown);
border-radius:.5rem;padding:.5rem .6rem;margin:0 0 .5rem;overflow-wrap:anywhere}
.hpin.ok{border-left-color:var(--ok)}.hpin.warn{border-left-color:var(--warn)}.hpin.fail{border-left-color:var(--fail)}
.hpin .k{font-size:.78rem}.hpin .pv{font-size:1.1rem;font-weight:650}.hpin p{margin:.15rem 0;font-size:.85rem}
.hpin .meta{font-size:.78rem;color:var(--mute)}
.trend{display:flex;align-items:center;gap:.5rem;margin:.25rem 0;font-size:.78rem;color:var(--mute)}
svg.sp{flex:none}.sp polyline{fill:none;stroke:var(--unknown);stroke-width:1.8}
.sp circle{fill:var(--unknown)}.sp line{stroke:var(--mute);stroke-width:1;stroke-dasharray:3 3}
.sp.ok polyline{stroke:var(--ok)}.sp.ok circle{fill:var(--ok)}.sp.warn polyline{stroke:var(--warn)}
.sp.warn circle{fill:var(--warn)}.sp.fail polyline{stroke:var(--fail)}.sp.fail circle{fill:var(--fail)}
@media (max-width:68rem){.hrail{grid-template-columns:repeat(4,minmax(0,1fr))}.hcols{grid-template-columns:1fr}}
@media (max-width:40rem){.ap{padding:.7rem .75rem}.act{flex-direction:column;align-items:stretch}
.act input[type=text]{flex:none;width:100%;min-height:3rem;font-size:1rem}
.act .btns{width:100%}.btn{flex:1;min-height:3.25rem;font-size:1.05rem}
.ap .body{max-height:none}}
@media (max-width:60rem){.split{grid-template-columns:1fr}}
@media (max-width:40rem){.maptable,.maptable caption,.maptable tbody,.maptable tr,.maptable td{display:block}
.maptable thead{display:none}.maptable tr{border-bottom:1px solid var(--line);padding:.4rem 0}
.maptable td{border:0;padding:.1rem .5rem;overflow-wrap:anywhere}
.maptable td::before{content:attr(data-h) ": ";color:var(--mute)}}
@media (max-width:40rem){body{display:block}nav{width:auto;border-right:0;
border-bottom:1px solid var(--line)}.board{grid-auto-flow:row;grid-auto-columns:auto}.prow{grid-template-columns:1fr}
.hrail{grid-template-columns:repeat(2,minmax(0,1fr))}.track{flex-wrap:wrap;row-gap:.5rem}.stn{flex:1 0 24%}.lrow{grid-template-columns:1fr}
.hudp nav{display:flex}}
"""
_CSS += webapp.BACK_CSS
# the page "Attack tests" (.attack_tests_page): every selector is its own, below .at
_CSS += """
.at{max-width:70rem}.at h3{margin:1.5rem 0 .5rem;font-size:1.02rem}.at p{margin:0}
.at h4{margin:0 0 .6rem;font-size:1.02rem}.at small{color:var(--mute);font-size:.82rem;font-weight:400}
.at .at-lead{font-size:1.2rem;line-height:1.35;font-weight:600}.at .at-sub{color:var(--mute);margin-top:.35rem}
.at .hcard{margin:.8rem 0 0}
.at-misses{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.7rem}
.at-miss{background:rgba(248,113,113,.08);border:1px solid var(--line);border-left:.3rem solid var(--fail);
border-radius:.4rem;padding:.75rem .9rem;min-width:0;overflow-wrap:anywhere}
.at .at-tag{color:var(--fail);font-weight:600;font-size:.86rem;margin-bottom:.2rem}
.at dl{display:block}.at dt{color:var(--mute);font-size:.82rem;margin-top:.55rem}
.at-list{list-style:none;margin:0;padding:.2rem .8rem;background:var(--panel);border:1px solid var(--line);
border-radius:.4rem}
.at-item{display:grid;grid-template-columns:minmax(0,1fr) 8.5rem 9.5rem 20rem;gap:.8rem;align-items:center;
padding:.6rem 0;border-top:1px solid var(--line);overflow-wrap:anywhere}.at-item:first-child{border-top:0}
.at-what{display:flex;gap:.55rem;min-width:0}.at-what small,.at-when small{display:block}.at-yes{color:var(--ok)}
.at-secs,.at-when{font-variant-numeric:tabular-nums}.at-secs{text-align:right;white-space:nowrap}
.at .at-old{color:var(--ink);font-weight:600;white-space:nowrap}
.at-hist{display:flex;flex-wrap:wrap;gap:.25rem;list-style:none;margin:0;padding:0}
.at-hist li{width:3.1rem;text-align:center;border:1px solid var(--line);border-radius:.3rem;padding:.1rem 0;
line-height:1.2}.at-hist b{display:block}.at-hist span{display:block;font-size:.68rem;color:var(--mute);
white-space:nowrap}.at-hist .at-ok b{color:var(--ok)}.at-hist .at-no{border:2px solid var(--fail)}
.at-hist .at-no b{color:var(--fail)}.at-miss .at-hist{margin-top:.2rem}
.at .at-key{color:var(--mute);font-size:.86rem;margin-bottom:.5rem}
.at .at-quiet{color:var(--mute);margin-top:1.3rem;padding-top:.8rem;border-top:1px solid var(--line)}
.at .at-quiet+.at-quiet{margin-top:.5rem;padding-top:0;border-top:0}.at-quiet a{text-decoration:underline}
.at-rules{list-style:none;margin:.8rem 0;padding:.2rem .8rem;background:var(--panel);border:1px solid var(--line);
border-radius:.4rem}.at-rules li{padding:.45rem 0;border-top:1px solid var(--line);overflow-wrap:anywhere}
.at-rules li:first-child{border-top:0}
@media (max-width:72rem){.at-misses{grid-template-columns:minmax(0,1fr)}
.at-item{grid-template-columns:minmax(0,1fr) auto;gap:.4rem .6rem;padding:.7rem 0}.at-what{grid-column:1/3}
.at-secs{text-align:left;padding-left:1.4rem}.at-when{text-align:right}.at-when small{display:inline;margin-left:.4rem}
.at-when small.at-old{display:block;margin:0}.at-item .at-hist{grid-column:1/3;padding-left:1.4rem}}
.pglist{columns:14rem;column-gap:1.25rem;margin:.75rem 0}
.pggroup{margin:0 0 .9rem}
.pggroup h4{margin:0 0 .25rem;font-size:.75rem;text-transform:uppercase;letter-spacing:.04em;
color:var(--mute);break-after:avoid}
.pglist ul{list-style:none;margin:0;padding:0}.pglist li{break-inside:avoid}
.pglist a,.pglist .off{display:block;padding:.35rem .5rem;border-radius:.3rem;text-decoration:none;
overflow-wrap:anywhere}
.pglist a:hover{background:var(--panel)}.pglist .ext::after{content:" \\2197";color:var(--mute)}
.pglist .off{color:var(--mute)}
@media (max-width:40rem){.pglist{columns:1}}
@media (pointer:coarse),(max-width:40rem){
.pglist a,.pglist .off{display:flex;align-items:center;min-height:44px;padding:.5rem}}
"""


#: logical ids that always have a page (a capability has one only when it is a conformance
#: capability: the module's ``links.contract`` names it then)
def style_hash() -> str:
    """CSP source for the page's one inline ``<style>`` (``hnx status serve`` sends it)."""
    digest = hashlib.sha256(_CSS.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


_LOGICAL_PAGES = {
    "svc": "systems/{}.md",
    "status": "status/sources.md#{}",
}
#: which of a module's links a tile shows, in order (``page`` is ``service``'s page again)
_TILE_LINKS = ("service", "contract", "capability")


def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _state(s: str) -> str:
    return f'<span class="s {_e(s)}">{_e(s)}</span>'


def _link(target: str | None, docs_base: str) -> str:
    """A logical id or relative path as escaped HTML: a link when it maps to a page."""
    if not target:
        return ""
    kind, _, rest = target.partition(":")
    if rest and kind in _LOGICAL_PAGES:
        href = f"{docs_base}/{_LOGICAL_PAGES[kind].format(rest)}"
        return f'<a href="{_e(href)}"><code>{_e(target)}</code></a>'
    if not rest and target.startswith("docs/"):
        href = f"{docs_base}/{target[len('docs/') :]}"
        return f'<a href="{_e(href)}"><code>{_e(target)}</code></a>'
    return f"<code>{_e(target)}</code>"


def _rows(rows: Sequence[Mapping[str, Any]], docs_base: str) -> str:
    if not rows:
        return ""
    body = "".join(
        f"<tr><td>{_state(r['state'])}</td><td>{_e(r.get('module'))}</td><td>{_e(r.get('item'))}</td>"
        f"<td>{_e(r.get('summary'))}</td><td>{_link(r.get('link'), docs_base)}</td></tr>"
        for r in rows
    )
    return (
        "<table><thead><tr><th>State</th><th>Module</th><th>Item</th><th>Summary</th>"
        f"<th>Link</th></tr></thead><tbody>{body}</tbody></table>"
    )


def _exceptions(p: Mapping[str, Any], docs_base: str) -> str:
    parts = [f'<p class="green">{p["ok"]} ok</p>']
    if p["total"] != p["ok"]:
        parts.append(f'<p class="muted">of {p["total"]} items</p>')
    if p.get("live"):
        live = "".join(
            f"<li>{_e(r['module'])} / {_e(r['item'])}: {_e(r['summary'])}</li>" for r in p["live"]
        )
        parts.append(f'<h3>Live work</h3><ul class="live">{live}</ul>')
    if p.get("attention"):
        parts.append('<h3>Needs attention</h3><div class="attention">')
        parts.append(_rows(p["attention"], docs_base) + "</div>")
    return "".join(parts)


def _grid(p: Mapping[str, Any], docs_base: str) -> str:
    tiles = []
    for m in p["modules"]:
        c = m["counts"]
        count = ", ".join(f"{c[s]} {s}" for s in ("fail", "stale", "unknown", "warn", "ok") if c[s])
        bad = [i for i in m.get("items", ()) if i["state"] != "ok"]
        items = "".join(
            f"<li>{_state(i['state'])} {_e(i['item'])}: {_e(i['summary'])}</li>" for i in bad
        )
        ml = m.get("links", {})
        links = " ".join(_link(ml[k], docs_base) for k in _TILE_LINKS if k in ml)
        tiles.append(
            f'<div class="tile {_e(m["state"])}">'
            + (f"<h3>{_e(m['module'])}</h3>" if "module" in m else "")  # withdrawn when public
            + f'{_state(m["state"])} <span class="muted">{_e(count or "no items")}</span>'
            f"{'<ul>' + items + '</ul>' if items else ''}"
            f'<div class="muted">{links}</div></div>'
        )
    return (
        f'<div class="tiles">{"".join(tiles)}</div>'
        if tiles
        else '<p class="muted">nothing selected</p>'
    )


#: the source table's columns: (heading, the field that decides whether the column is shown,
#: the cell); a column whose field no row carries (the public view withdraws them) is left out
_SOURCE_COLUMNS = (
    ("State", "state", lambda s, d: _state(s["state"])),
    ("Source", "id", lambda s, d: _link("status:" + s["id"], d)),
    ("Kind", "kind", lambda s, d: _e(s.get("kind"))),
    ("Module", "module", lambda s, d: _e(s.get("module"))),
    ("Interval / stale after", "interval_s",
     lambda s, d: f"{_e(s.get('interval_s'))}s / {_e(s.get('stale_after_s'))}s"),
    ("Last read", "last_ok", lambda s, d: _e(s.get("last_ok") or "never")),
    ("Error", "error", lambda s, d: _e(s.get("error") or "")),
    ("What", "what", lambda s, d: _e(s.get("what"))),
)  # fmt: skip


def _sources(p: Mapping[str, Any], docs_base: str) -> str:
    if "sources" not in p:  # the public view withdraws the source table (ADR-0033)
        return '<p class="muted">withheld from the public view: the counts say how many</p>'
    rows = p["sources"]
    cols = [c for c in _SOURCE_COLUMNS if c[1] in ("state", "id") or any(c[1] in s for s in rows)]
    head = "".join(f"<th>{_e(h)}</th>" for h, _, _ in cols)
    body = "".join(
        "<tr>" + "".join(f"<td>{cell(s, docs_base)}</td>" for _, _, cell in cols) + "</tr>"
        for s in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


_PANELS = {"exceptions": _exceptions, "grid": _grid, "sources": _sources}


@dataclass(frozen=True)
class MenuEntry:
    """One resolved entry of ``doc["menu"]``: a link, or unavailable with a reason."""

    id: str
    title: str
    kind: str
    panel: str = ""
    href: str = ""
    external: bool = False
    why: str = ""


def menu_groups(
    doc: Mapping[str, Any],
    *,
    live: bool = False,
    private: bool = False,
    home: str | None = None,
    panels: str | None = None,
) -> list[tuple[str, list[MenuEntry]]]:
    """``[(group, entries)]`` of ``doc["menu"]`` in order, with each address resolved once for
    :func:`nav_html`, the start page and ``/hud/pages``.  Leading ungrouped entries sit under
    ``""``."""
    prefix = (panels or "/index.html") if (live and private) else ("/" if live else (home or ""))
    groups: list[tuple[str, list[MenuEntry]]] = []
    current: str | None = None
    for m in doc.get("menu") or ():
        grp = str(m.get("group") or "")
        if grp == "private" and not (private and m.get("available", True)):
            continue
        kind = str(m.get("kind") or "")
        panel = str(m.get("panel") or "")
        avail = bool(m.get("available", True))
        href, ext, why = "", False, ""
        if kind == "panel":
            href = f"{prefix}#view-{m['id']}"
        elif kind == "page":
            if live and avail:  # the public view withdraws href: the path is the code's
                href = str(m.get("href") or PAGE_PANELS[panel])
            elif avail and panel in GENERATED_PANELS:  # in --private-out
                href = f"{panel}.html"
            else:
                why = "served live by hnx status serve" if not live else "no activity store"
        elif avail and m.get("href"):
            href, ext = str(m["href"]), True
        elif avail:  # the public view withdraws a lab service's address
            why = "lab only"
        else:
            why = "not registered"
        if grp != current:
            current = grp
            groups.append((grp, []))
        groups[-1][1].append(
            MenuEntry(
                str(m.get("id") or ""),
                str(m.get("title") or ""),
                kind,
                panel,
                href,
                ext,
                why,
            )
        )
    return groups


def _menu_item_html(entry: MenuEntry) -> str:
    if entry.href and entry.external:
        return (
            f'<a class="ext" href="{_e(entry.href)}" rel="noopener noreferrer">'
            f"{_e(entry.title)}</a>"
        )
    if entry.href:
        return f'<a href="{_e(entry.href)}">{_e(entry.title)}</a>'
    return f'<span class="off" title="{_e(entry.why)}">{_e(entry.title)}</span>'


def menu_list_html(
    doc: Mapping[str, Any],
    *,
    live: bool = True,
    private: bool = True,
    panels: str | None = None,
) -> str:
    """Every entry of ``doc["menu"]`` in its groups as a list of links, for the start page's fold
    and ``/hud/pages``."""
    parts = []
    for grp, entries in menu_groups(doc, live=live, private=private, panels=panels):
        head = f"<h4>{_e(grp)}</h4>" if grp else ""
        rows = "".join(f"<li>{_menu_item_html(e)}</li>" for e in entries)
        parts.append(f'<div class="pggroup">{head}<ul>{rows}</ul></div>')
    if doc.get("act_via"):
        link = f'<a class="ext" href="{_e(doc["act_via"])}">Make a change</a>'
        parts.append(f'<div class="pggroup"><ul><li>{link}</li></ul></div>')
    return f'<div class="pglist">{"".join(parts)}</div>'


def nav_html(
    doc: Mapping[str, Any],
    *,
    live: bool = False,
    private: bool = False,
    home: str | None = None,
    panels: str | None = None,
    note: str = "",
) -> str:
    """The menu, the same on every page, the home page included.  ``live``: served by ``hnx status
    serve`` (page entries link to their live pages; in the static file they are marked live-only, except the
    maps ``hnx status render --private-out`` writes as ``<panel>.html``, linked from the private pages beside them, the
    private ``index.html`` included).  ``private``: the request passed the trusted front
    door -- only then is the private group rendered at all, and then only its pages that are
    served (the Approvals entry appears only when approvals are configured).  ``home``: the page
    the panel anchors live on, for a static page other than ``index.html``.  A live ``private``
    menu links its panels to ``/index.html#view-<id>`` (or ``panels``) and starts with a Home link to ``/``.
    ``note``: words added behind the count in its heading."""
    nav: list[str] = []
    if live and private:
        # a signed-in reader's ``/`` may be the HUD (:mod:`homelabnext.status.hud`): the panels
        # live on /index.html, the public page (or ``panels``, the HUD's named view of the full
        # document, LL-633), and Home goes to the root
        nav.append('<a href="/">Home</a>')
    for grp, entries in menu_groups(doc, live=live, private=private, home=home, panels=panels):
        if grp:
            nav.append(f'<div class="grp">{_e(grp)}</div>')
        nav.extend(_menu_item_html(e) for e in entries)
    if doc.get("act_via"):
        nav.append(f'<a class="ext" href="{_e(doc["act_via"])}">Make a change</a>')
    s = doc["summary"]
    return (
        f"<nav><h1>{_e(doc['title'])}</h1><p>read-only &middot; {_e(doc['generated_at'])}"
        f"<br>{s['ok']}/{s['total']} ok{_e(note)}</p>{''.join(nav)}</nav>"
    )


def shell_html(
    doc: Mapping[str, Any],
    title: str,
    main: str,
    *,
    nav: str,
    refresh_s: int | None = None,
    head: str = "",
    tail: str = "",
    theme: str | None = None,
    body_class: str = "",
    app: bool = True,
) -> str:
    """One page of the shell: the menu and ``main`` (already-escaped HTML).  ``body_class``: a
    fixed class on ``<body>`` (the HUD's top-bar layout; never from data).  ``head``/``tail``:
    trusted markup before the hub's stylesheet (so a CSP meta comes first) and at the end of
    ``body`` (the interactive maps' own
    stylesheet and script, :mod:`homelabnext.status.maps.assets`); ``theme``: a fixed
    ``data-theme`` on ``<html>`` (those maps start dark).  ``app``: link the web app's manifest and
    icons (:mod:`homelabnext.status.webapp`); False for a signed-out reader and for a written
    file, whose routes would answer ``403`` or not exist."""
    meta = f'<meta http-equiv="refresh" content="{int(refresh_s)}">' if refresh_s else ""
    attrs = f' data-theme="{_e(theme)}"' if theme else ""
    body = f' class="{_e(body_class)}"' if body_class else ""
    head = (webapp.HEAD if app else "") + head
    return (
        "<!doctype html>\n"
        f'<html lang="en"{attrs}><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">{meta}'
        f"<title>{_e(title)}</title>{head}<style>{_CSS}</style></head><body{body}>"
        f"{nav}<main>{main}</main>{tail}</body></html>\n"
    )


def render_html(
    doc: Mapping[str, Any],
    *,
    docs_base: str = "docs",
    live: bool = False,
    private: bool = False,
    panels: str | None = None,
    draw: Mapping[str, Callable[[str, Mapping[str, Any]], str]] | None = None,
) -> str:
    """The page for one status document (deterministic).  ``draw``: the named view's own drawing
    of a panel kind, called with the view id and its payload (:mod:`homelabnext.status.hud_panels`,
    for a signed-in viewer only); the public page has none."""
    sections = []
    titles = {m["id"]: m["title"] for m in doc["menu"]}
    order = sorted(doc["views"], key=lambda v: (v == doc["main"], list(titles).index(v)))
    for vid in order:
        p = doc["views"][vid]
        cls = "view main" if vid == doc["main"] else "view"
        own = (draw or {}).get(p["panel"])
        body = own(vid, p) if own else _PANELS[p["panel"]](p, docs_base)
        sections.append(
            f'<section id="view-{_e(vid)}" class="{cls}" data-panel="{_e(p["panel"])}">'
            f"<h2>{_e(titles[vid])}</h2>{body}</section>"
        )
    nav = nav_html(doc, live=live, private=private, panels=panels)
    return shell_html(doc, doc["title"], "".join(sections), nav=nav, app=live and private)


def write(
    out: str | Path, doc: Mapping[str, Any], *, docs_base: str = "docs", releases: Any = None
) -> list[Path]:
    """Write ``index.html`` and ``status.json`` into ``out``; returns the paths.  Both are the
    public view, so both are the document through its release transform
    (:func:`homelabnext.status.views.public_status`); ``releases``: the registry (default the
    hub's)."""
    page_doc = public_status(doc, releases)
    data_doc = public_status(doc, releases, contract=True)
    d = Path(out)
    d.mkdir(parents=True, exist_ok=True)
    page, data = d / "index.html", d / "status.json"
    page.write_text(render_html(page_doc, docs_base=docs_base), encoding="utf-8")
    data.write_text(dumps(data_doc), encoding="utf-8")
    return [page, data]
