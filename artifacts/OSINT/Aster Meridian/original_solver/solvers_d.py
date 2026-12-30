import hashlib, math, random
from collections import Counter, defaultdict
from itertools import combinations

def solve_drifted_clocks(j):
    by_ch = defaultdict(list)
    for ch, t, y in j["tie_points"]:
        by_ch[ch].append((t, y))
    
    def fit_quad(p1, p2, p3):
        t1, y1 = p1; t2, y2 = p2; t3, y3 = p3
        if t1 == t2 or t2 == t3 or t1 == t3:
            return None
        # Compute a, b, c using exact integer arithmetic
        d = (t1 - t2) * (t1 - t3) * (t2 - t3)
        num_a = t3*(y2 - y1) + t2*(y1 - y3) + t1*(y3 - y2)
        if num_a % d != 0:
            return None
        a = num_a // d
        if a <= 0:
            return None
        num_b = t3*t3*(y1 - y2) + t2*t2*(y3 - y1) + t1*t1*(y2 - y3)
        if num_b % d != 0:
            return None
        b = num_b // d
        c = y1 - a*t1*t1 - b*t1
        return (a, b, c)
    
    models = {}
    rng = random.Random(42)
    for ch, pts in by_ch.items():
        # Try triples until we get a majority inlier model
        best = (0, None)
        n = len(pts)
        # Try random triples (fast and exact)
        for _ in range(500):
            p1, p2, p3 = rng.sample(pts, 3)
            m = fit_quad(p1, p2, p3)
            if m is None:
                continue
            a, b, c = m
            inliers = sum(1 for t, y in pts if a*t*t + b*t + c == y)
            if inliers > best[0]:
                best = (inliers, m)
                if inliers > n * 0.65:
                    break
        assert best[1] is not None and best[0] >= 4, f"ch {ch}: best={best} of {n}"
        models[ch] = best[1]
    
    out = []
    for ch, y in j["targets"]:
        a, b, c = models[ch]
        # Solve a*t^2 + b*t + (c - y) = 0 for integer t in [0, 100000)
        disc = b*b - 4*a*(c - y)
        assert disc >= 0
        s = math.isqrt(disc)
        assert s*s == disc
        sols = []
        for num in (-b + s, -b - s):
            if num % (2*a) == 0:
                t = num // (2*a)
                if 0 <= t < 100000:
                    sols.append(t)
        assert len(sols) == 1, f"ch {ch} y={y}: sols={sols}"
        out.append(str(sols[0]))
    ans = ",".join(out)
    if "answer_sha256" in j:
        assert hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"], f"sha mismatch: {ans}"
    return ans

def solve_sable_grammar(j):
    examples = j["examples"]
    queries = j["queries"]
    
    # Helper: longest common prefix / suffix of a collection of strings
    def lcp(words):
        if not words: return ""
        p = words[0]
        for w in words[1:]:
            while not w.startswith(p):
                p = p[:-1]
                if not p: return ""
        return p
    def lcs(words):
        return lcp([w[::-1] for w in words])[::-1]
    
    # Step 1: Identify word-order template for each tense!
    # Look at examples where all 3 words appear in different tenses or find verbs first
    # Actually, verbs have a 2-char suffix for tense (and NO role prefix like subj/obj)!
    # Let's check word length / suffix distributions by gloss tense.
    # For each example, track sets of words co-occurring with each verb gloss, subj gloss, obj gloss.
    by_tense = defaultdict(list)
    for ex in examples:
        g = ex["gloss"]
        if "?" in g:
            continue
        by_tense[g[5]].append((ex["utterance"].split(), g))
    
    # For each position pos in 0,1,2 and each tense, count how often the word's 2-char suffix is consistent
    # Even better: compute Mutual Information / conditional entropy of pos given (subj, verb, obj)!
    tense_order = {}
    tense_affix = {}
    noun_role_affix = {} # ('subj'|'obj') -> (prefix, suffix) or affix
    
    # Find which position holds the verb for each tense:
    # The verb word's ending (last 2 chars) should be constant within a tense!
    for tense, rows in by_tense.items():
        pos_suf = {}
        for p in range(3):
            ws = [w[p] for w, _ in rows]
            s = lcs(ws)
            pos_suf[p] = s
        # Also check prefixes
        pos_pre = {}
        for p in range(3):
            ws = [w[p] for w, _ in rows]
            pos_pre[p] = lcp(ws)
        # Position whose lcp+lcs has a tense marker (verb has unique suffix not shared with nouns)
        # Actually, verb positions have len(distinct_words) == len(distinct_verbs)
        best_v = None
        for p in range(3):
            w_to_v = defaultdict(set)
            for w, g in rows:
                w_to_v[w[p]].add(g[2])
            avg_v = sum(len(s) for s in w_to_v.values()) / len(w_to_v)
            if best_v is None or avg_v < best_v[0]:
                best_v = (avg_v, p)
        vp = best_v[1]
        # Between remaining two positions, find which is subj vs obj
        rem = [p for p in range(3) if p != vp]
        scores = {}
        for sp, op in [(rem[0], rem[1]), (rem[1], rem[0])]:
            w_to_s = defaultdict(set)
            w_to_o = defaultdict(set)
            for w, g in rows:
                w_to_s[w[sp]].add(g[0])
                w_to_o[w[op]].add(g[3])
            sc = sum(len(s) for s in w_to_s.values()) / len(w_to_s) + sum(len(s) for s in w_to_o.values()) / len(w_to_o)
            scores[(sp, op)] = sc
        (sp, op), _ = min(scores.items(), key=lambda x: x[1])
        tense_order[tense] = (sp, vp, op)
        # Verb tense affix: lcp/lcs across verb words in this tense
        vwords = [w[vp] for w, _ in rows]
        tense_affix[tense] = (lcp(vwords), lcs(vwords))
    
    # Step 2: Determine noun role affixes (subj vs obj) and number affixes (one vs many)
    role_num_words = defaultdict(list)
    for ex in examples:
        g = ex["gloss"]
        if "?" in g:
            continue
        tense = g[5]
        sp, vp, op = tense_order[tense]
        ws = ex["utterance"].split()
        role_num_words[("subj", g[1])].append(ws[sp])
        role_num_words[("obj", g[4])].append(ws[op])
    
    affixes = {}
    for key, ws in role_num_words.items():
        affixes[key] = (lcp(ws), lcs(ws))
    
    # Build stem -> gloss dictionaries (for nouns: (stem, num) -> noun, and stem -> noun fallback)
    # and verb stem -> verb gloss
    verb_map = {}      # stem -> verb_gloss
    verb_word_map = {} # surface -> (verb_gloss, tense)
    noun_sn_map = {}   # (stem, num) -> noun_gloss
    noun_stem_map = defaultdict(Counter)
    noun_word_map = {} # surface -> (role, noun_gloss, num)
    
    def strip_aff(w, pre, suf):
        if w.startswith(pre) and w.endswith(suf) and len(w) > len(pre) + len(suf):
            return w[len(pre):len(w)-len(suf) if suf else len(w)]
        return None
    
    for ex in examples:
        g = ex["gloss"]
        tense = g[5]
        if tense == "?":
            continue
        sp, vp, op = tense_order[tense]
        ws = ex["utterance"].split()
        # Verb
        if g[2] != "?":
            vpre, vsuf = tense_affix[tense]
            vstem = strip_aff(ws[vp], vpre, vsuf)
            if vstem is not None:
                verb_map[vstem] = g[2]
            verb_word_map[ws[vp]] = (g[2], tense)
        # Subj
        if g[0] != "?" and g[1] != "?":
            pre, suf = affixes[("subj", g[1])]
            st = strip_aff(ws[sp], pre, suf)
            if st is not None:
                noun_sn_map[(st, g[1])] = g[0]
                noun_stem_map[st][g[0]] += 1
            noun_word_map[ws[sp]] = ("subj", g[0], g[1])
        # Obj
        if g[3] != "?" and g[4] != "?":
            pre, suf = affixes[("obj", g[4])]
            st = strip_aff(ws[op], pre, suf)
            if st is not None:
                noun_sn_map[(st, g[4])] = g[3]
                noun_stem_map[st][g[3]] += 1
            noun_word_map[ws[op]] = ("obj", g[3], g[4])
    
    # Debug print if needed:
    # print("tense_order:", tense_order)
    # print("tense_affix:", tense_affix)
    # print("noun affixes:", affixes)
    
    def match_verb(w):
        if w in verb_word_map:
            return verb_word_map[w]
        cands = []
        for tense, (pre, suf) in tense_affix.items():
            st = strip_aff(w, pre, suf)
            if st is not None and st in verb_map:
                cands.append((verb_map[st], tense))
        if len(cands) == 1:
            return cands[0]
        return None
    
    def match_noun(w):
        if w in noun_word_map:
            return noun_word_map[w]
        cands = []
        for (role, num), (pre, suf) in affixes.items():
            st = strip_aff(w, pre, suf)
            if st is not None and (st, num) in noun_sn_map:
                cands.append((role, noun_sn_map[(st, num)], num))
        if len(cands) == 1:
            return cands[0]
        if not cands:
            for (role, num), (pre, suf) in affixes.items():
                st = strip_aff(w, pre, suf)
                if st is not None and st in noun_stem_map:
                    cands.append((role, noun_stem_map[st].most_common(1)[0][0], num))
            if len(cands) == 1:
                return cands[0]
        # Deduplicate
        u = list(dict.fromkeys(cands))
        if len(u) == 1:
            return u[0]
        return u[0] if u else None
    
    # Decode queries
    out = []
    for q in queries:
        ws = q.split()
        # Find which word is verb
        parsed = None
        for tense, (sp, vp, op) in tense_order.items():
            vpre, vsuf = tense_affix[tense]
            if not (ws[vp].startswith(vpre) and ws[vp].endswith(vsuf)):
                continue
            vst = strip_aff(ws[vp], vpre, vsuf)
            if vst not in verb_map and ws[vp] not in verb_word_map:
                continue
            vgloss = verb_word_map[ws[vp]][0] if ws[vp] in verb_word_map else verb_map[vst]
            # Parse subj and obj
            sm = None
            for num in ("one", "many"):
                pre, suf = affixes[("subj", num)]
                st = strip_aff(ws[sp], pre, suf)
                if st is not None and (st, num) in noun_sn_map:
                    sm = (noun_sn_map[(st, num)], num)
                    break
            om = None
            for num in ("one", "many"):
                pre, suf = affixes[("obj", num)]
                st = strip_aff(ws[op], pre, suf)
                if st is not None and (st, num) in noun_sn_map:
                    om = (noun_sn_map[(st, num)], num)
                    break
            if sm and om:
                parsed = [sm[0], sm[1], vgloss, om[0], om[1], tense]
                break
        if parsed is None:
            raise ValueError(f"failed to parse query: {q} (tense_order={tense_order}, tense_affix={tense_affix}, affixes={affixes})")
        out.append("-".join(parsed).lower())
    return "|".join(out)
