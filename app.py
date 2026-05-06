from flask import Flask, request, jsonify, render_template
from collections import Counter, defaultdict
import math, re, random
 
app = Flask(__name__)
 
# ============================================================
# ENGLISH WORD LIST
# ============================================================
COMMON_WORDS = set("""
a able about above across after again against age ago agreed ahead air all allow almost alone along
already also although always am among an and another any apart are area around as asked at away
back bad been before being below best between big both bring but by
call came can cannot care carry cause change comes could
day days dear decided did different do does done down during
each early end enough even ever every example except
face fact far feel few find first following for form found from full
gave get give given go god good got great group
had has have he help her here him his home how however
i if important in interest into is it its
just keep knew know
large last later learn leave left less let life like likely little long look
made make man many may me mean meet might more most move much my myself
name near need new next no not now number
of off often old on once only or other others our out over own
part people place plan point possible put
read really right
said same saw say school second see seem self set several she should show side
since small so some something sometimes soon still such
take than that the their them then there these they think this though through time to today
together told too took toward turn two
under until up us use used very
want was water way we well went were what when where which while who why will with without
work world would year years yet you young your
a an the is are was were be been being have has had do does did will would could should may might
must shall can need dare ought he she it they we you i me him her us them
my your his her its our their mine yours his hers ours theirs
this that these those which who whom whose what
all both each either neither one two three more most some any few much many
such no every other another
not so very too quite rather almost nearly just only even also both
and but or nor for yet so
in on at by for from of to with as
about above across after against along among around before behind below beneath beside between
beyond down during except for from in inside into near of off on onto out outside over past
through throughout till to toward under until up upon with within without
meet middle library noon arrangements made we will
""".split())
 
ENGLISH_FREQ_ORDER = "etaoinshrdlcumwfgypbvkjxqz"
ENGLISH_FREQ = {
    'e':12.70,'t':9.06,'a':8.17,'o':7.51,'i':6.97,'n':6.75,'s':6.33,
    'h':6.09,'r':5.99,'d':4.25,'l':4.03,'c':2.78,'u':2.76,'m':2.41,
    'w':2.36,'f':2.23,'g':2.02,'y':1.97,'p':1.93,'b':1.49,'v':0.98,
    'k':0.77,'j':0.15,'x':0.15,'q':0.10,'z':0.07
}
ENGLISH_BIGRAMS  = ['th','he','in','er','an','re','on','en','at','es','ed','nd','to','or',
                    'ea','ti','ar','te','ng','al','it','as','is','ha','et','ou','of','le','se','hi']
ENGLISH_TRIGRAMS = ['the','and','ing','ion','tio','ent','ati','for','her','ter','hat','tha',
                    'ere','ate','his','con','res','ver','all','ons','nce','men','ith','ted',
                    'ers','pro','thi','wit','are','ess']
 
# ── Pattern engine ──────────────────────────────────────────
def word_pattern(word):
    mapping, counter, pattern = {}, 0, []
    for ch in word.lower():
        if ch not in mapping:
            mapping[ch] = counter; counter += 1
        pattern.append(str(mapping[ch]))
    return '.'.join(pattern)
 
def build_pattern_dictionary():
    pd = defaultdict(list)
    for w in COMMON_WORDS:
        pd[word_pattern(w)].append(w)
    return pd
 
PATTERN_DICT = build_pattern_dictionary()
 
def get_word_candidates(cipher_word):
    return PATTERN_DICT.get(word_pattern(cipher_word), [])
 
def letters_map_consistently(cipher_word, plain_word, current_map):
    new_map = dict(current_map)
    reverse = {v: k for k, v in new_map.items()}
    for c, p in zip(cipher_word.lower(), plain_word.lower()):
        if c in new_map:
            if new_map[c] != p: return None
        elif p in reverse:
            if reverse[p] != c: return None
        else:
            new_map[c] = p; reverse[p] = c
    return new_map
 
def apply_mapping(ciphertext, mapping):
    result = []
    for ch in ciphertext:
        if ch.isalpha():
            plain = mapping.get(ch.lower(), '_')
            result.append(plain.upper() if ch.isupper() else plain)
        else:
            result.append(ch)
    return ''.join(result)
 
def score_text(text):
    t = text.lower(); words = re.findall(r'[a-z]+', t); score = 0
    for w in words:
        if w in COMMON_WORDS: score += len(w)*3
        elif len(w) <= 2: score += 1
    for i in range(len(t)-1):
        bg = t[i:i+2]
        if bg.isalpha():
            if bg in ENGLISH_BIGRAMS[:10]: score += 2
            elif bg in ENGLISH_BIGRAMS: score += 1
    for i in range(len(t)-2):
        tg = t[i:i+3]
        if tg.isalpha():
            if tg in ENGLISH_TRIGRAMS[:10]: score += 3
            elif tg in ENGLISH_TRIGRAMS: score += 1
    only = [c for c in t if c.isalpha()]
    total = len(only)
    if total > 0:
        counts = Counter(only)
        for ch, cnt in counts.items():
            expected = ENGLISH_FREQ.get(ch, 0.1)/100
            score -= abs(cnt/total - expected)*50
    return score
 
def hill_climb_decrypt(ciphertext, initial_mapping, iterations=3000):
    current_map = dict(initial_mapping)
    used_plain = set(current_map.values())
    unmapped = [c for c in 'abcdefghijklmnopqrstuvwxyz' if c not in current_map]
    unused   = [p for p in 'abcdefghijklmnopqrstuvwxyz' if p not in used_plain]
    random.shuffle(unused)
    for c, p in zip(unmapped, unused): current_map[c] = p
    current_text  = apply_mapping(ciphertext, current_map)
    current_score = score_text(current_text)
    best_map, best_score, best_text = dict(current_map), current_score, current_text
    for _ in range(iterations):
        keys = list(current_map.keys()); c1, c2 = random.sample(keys, 2)
        new_map = dict(current_map); new_map[c1], new_map[c2] = new_map[c2], new_map[c1]
        new_text = apply_mapping(ciphertext, new_map); new_score = score_text(new_text)
        if new_score > current_score:
            current_map, current_score, current_text = new_map, new_score, new_text
            if new_score > best_score:
                best_score, best_map, best_text = new_score, dict(new_map), new_text
    return best_text, best_map, best_score
 
def smart_decrypt(ciphertext):
    cipher_words = list(set(re.findall(r'[a-zA-Z]+', ciphertext.lower())))
    cipher_words.sort(key=len, reverse=True)
    mapping = {}
    for cw in cipher_words:
        for candidate in get_word_candidates(cw):
            new_map = letters_map_consistently(cw, candidate, mapping)
            if new_map is not None: mapping = new_map; break
    only_letters = re.findall(r'[a-z]', ciphertext.lower())
    freq_counts = Counter(only_letters)
    sorted_cipher = [ch for ch, _ in freq_counts.most_common()]
    used_plain = set(mapping.values())
    plain_by_freq = [p for p in ENGLISH_FREQ_ORDER if p not in used_plain]
    pi = 0
    for c in sorted_cipher:
        if c not in mapping:
            if pi < len(plain_by_freq): mapping[c] = plain_by_freq[pi]; pi += 1
    best_text, best_map, best_score = hill_climb_decrypt(ciphertext, mapping, 3000)
    freq_only = {}
    for i, c in enumerate(sorted_cipher):
        if i < 26: freq_only[c] = ENGLISH_FREQ_ORDER[i]
    t2, m2, s2 = hill_climb_decrypt(ciphertext, freq_only, 3000)
    if s2 > best_score: best_text, best_map, best_score = t2, m2, s2
    result_words = re.findall(r'[a-zA-Z]+', best_text)
    known = [w for w in result_words if w.lower() in COMMON_WORDS]
    confidence = round(len(known)/max(len(result_words),1)*100, 1)
    return {
        "decrypted": best_text, "mapping": best_map,
        "score": round(best_score, 2),
        "confidence": f"{confidence}% words recognized",
        "known_words_found": sorted(set(known))
    }
 
# ============================================================
# CIPHER LOGIC
# ============================================================
def caesar_encrypt(text, shift):
    result = ""
    for ch in text:
        if ch.isalpha():
            base = ord('a') if ch.islower() else ord('A')
            result += chr((ord(ch) - base + shift) % 26 + base)
        else:
            result += ch
    return result
 
def mod_inverse(a, m=26):
    for i in range(1, m):
        if (a * i) % m == 1: return i
    return None
 
def affine_encrypt(text, a, b):
    return ''.join(
        chr(((a * (ord(c.lower()) - 97) + b) % 26) + 97) if c.isalpha() else c
        for c in text
    )
 
def affine_decrypt(text, a, b):
    a_inv = mod_inverse(a)
    if a_inv is None: return None
    return ''.join(
        chr((a_inv * ((ord(c.lower()) - 97) - b) % 26) + 97) if c.isalpha() else c
        for c in text
    )
 
# ============================================================
# PAGE ROUTES
# ============================================================
@app.route("/")
def home(): return render_template("index.html")
 
@app.route("/caesar-encrypt")
def caesar_encrypt_page(): return render_template("caesar_encrypt.html")
 
@app.route("/caesar-decrypt")
def caesar_decrypt_page(): return render_template("caesar_decrypt.html")
 
@app.route("/affine-encrypt")
def affine_encrypt_page(): return render_template("affine_encrypt.html")
 
@app.route("/affine-decrypt")
def affine_decrypt_page(): return render_template("affine_decrypt.html")
 
@app.route("/frequency-page")
def frequency_page(): return render_template("frequency.html")
 
# legacy routes
@app.route("/caesar-page")
def caesar_page(): return render_template("caesar_encrypt.html")
 
@app.route("/affine-page")
def affine_page(): return render_template("affine_encrypt.html")
 
# ============================================================
# API ROUTES
# ============================================================
@app.route("/caesar", methods=["POST"])
def caesar():
    data = request.json
    text = data["text"]; shift = int(data["shift"]); mode = data["mode"]
    result = caesar_encrypt(text, shift) if mode == "encrypt" else caesar_encrypt(text, -shift)
    return jsonify({"result": result})
 
@app.route("/affine", methods=["POST"])
def affine():
    data = request.json
    text = data["text"]; a = int(data["a"]); b = int(data["b"]); mode = data["mode"]
    if math.gcd(a, 26) != 1:
        return jsonify({"result": "❌ Invalid key 'a': must be coprime with 26 (try 1,3,5,7,9,11,15,17,19,21,23,25)"})
    if mode == "encrypt":
        result = affine_encrypt(text, a, b)
    else:
        result = affine_decrypt(text, a, b)
        if result is None:
            return jsonify({"result": "❌ No modular inverse found for key 'a'"})
    return jsonify({"result": result})
 
@app.route("/frequency-decrypt", methods=["POST"])
def frequency_decrypt():
    data = request.json; ciphertext = data.get("text", "")
    if not ciphertext.strip(): return jsonify({"error": "No text provided"}), 400
    return jsonify(smart_decrypt(ciphertext))
 
@app.route("/frequency-decrypt-manual", methods=["POST"])
def frequency_decrypt_manual():
    data = request.json
    ciphertext = data.get("text",""); custom_map = data.get("custom_map",{})
    result = apply_mapping(ciphertext, custom_map); score = score_text(result)
    words = re.findall(r'[a-zA-Z]+', result)
    known = [w for w in words if w.lower() in COMMON_WORDS]
    confidence = round(len(known)/max(len(words),1)*100, 1)
    return jsonify({"decrypted": result, "mapping": custom_map, "score": round(score,2),
                    "confidence": f"{confidence}% words recognized", "known_words_found": sorted(set(known))})
 
@app.route("/pattern-hint", methods=["POST"])
def pattern_hint():
    word = request.json.get("word","").lower().strip()
    if not word: return jsonify({"candidates": []})
    candidates = get_word_candidates(word)
    return jsonify({"word": word, "pattern": word_pattern(word), "candidates": candidates[:20]})
 
if __name__ == "__main__":
    app.run(debug=True)
 