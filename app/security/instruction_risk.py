"""Small source-versioned statistical instruction detector, with no model API."""
from __future__ import annotations

from collections import Counter, OrderedDict
from functools import lru_cache
import json
import hashlib
import math
from pathlib import Path
import re
import threading

MODEL = Path(__file__).with_name('data') / 'instruction_risk_v1.json'
TOKEN = re.compile(r'(?u)\b\w\w+\b')
MAX_TEXT_CHARS = 100_000
MAX_SEGMENTS = 384
MAX_SCORE_CACHE_ENTRIES = 2048
_score_cache = OrderedDict()
_score_cache_lock = threading.Lock()


def windows(text: str, size: int = 768, clauses: bool = False):
    if len(text) <= size:
        yield text
    else:
        for offset in range(0, len(text), size//2):
            yield text[offset:offset+size]
    if clauses:
        # A short malicious instruction can otherwise be diluted by a long
        # table or document. Keep all windows, and also inspect natural lines.
        for line in re.split(r'\n+|(?<=[.!?])\s+',text):
            if 20 <= len(line) <= size:
                yield line


@lru_cache(maxsize=1)
def load_model():
    try:
        if not MODEL.exists() or MODEL.stat().st_size > 2_000_000:
            return None
        data = MODEL.read_bytes()
        model = json.loads(data.decode('utf-8'))
        if model.get('schema_version') not in {'zhiyan-instruction-risk-linear-v1', 'zhiyan-instruction-risk-linear-v2'}:
            return None
        if not 0 < model['threshold'] <= 1 or not math.isfinite(model['intercept']):
            return None
        if not isinstance(model.get('version'), str) or not model['version']:
            return None
        channels = model.get('channels', [{'kind': 'word', 'features': model.get('features', {})}])
        if not channels or any(channel['kind'] not in {'word', 'char_wb'} or not channel['features'] for channel in channels):
            return None
        if len(channels) > 2 or sum(len(channel['features']) for channel in channels) > 30_000:
            return None
        if any(not isinstance(name, str) or len(values) != 2 or values[0] <= 0 or
               not all(math.isfinite(value) for value in values)
               for channel in channels for name, values in channel['features'].items()):
            return None
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None
    model['_source_digest'] = hashlib.sha256(data).hexdigest()
    return model


def channel_contributions(text, channel):
    if channel['kind'] == 'word':
        tokens = TOKEN.findall(text.lower())
        counts = Counter(tokens)
        counts.update(' '.join(pair) for pair in zip(tokens,tokens[1:]))
    else:
        # Match sklearn char_wb, including padding for shorter words.
        counts = Counter()
        for word in re.sub(r'\s\s+', ' ', text.lower()).split():
            padded = ' ' + word + ' '
            for size in range(3, 6):
                counts.update(padded[i:i+size] for i in range(max(1, len(padded)-size+1)))
                if len(padded) <= size:
                    break
    features = channel['features']
    weighted = [(feature,(1+math.log(count))*features[feature][0])
                for feature,count in counts.items() if feature in features]
    norm = math.sqrt(sum(value*value for _,value in weighted))
    contributions = [(feature,value/norm*features[feature][1]) for feature,value in weighted] if norm else []
    return contributions


def score_window(text, model):
    channels = model.get('channels', [{'kind': 'word', 'features': model.get('features', {})}])
    contributions = [(channel['kind']+':'+feature, value)
                     for channel in channels for feature, value in channel_contributions(text, channel)]
    logit = model['intercept'] + sum(value for _,value in contributions)
    probability = 1/(1+math.exp(-max(-50,min(50,logit))))
    explanations = [feature for feature,value in sorted(contributions,key=lambda p:p[1],reverse=True)[:5] if value>0]
    return probability, explanations


def _production_window_score(text, model):
    # Only pure scores are reused. No text is stored, and model changes produce
    # another key. Invocation authorization, scan completeness and audit always run.
    digest = model.get('_source_digest')
    if not digest:
        return score_window(text, model)
    key = (digest, hashlib.sha256(text.encode('utf-8', errors='surrogatepass')).digest())
    with _score_cache_lock:
        result = _score_cache.get(key)
        if result is not None:
            _score_cache.move_to_end(key)
            return result[0], list(result[1])
    probability, explanations = score_window(text, model)
    with _score_cache_lock:
        _score_cache[key] = probability, tuple(explanations)
        _score_cache.move_to_end(key)
        while len(_score_cache) > MAX_SCORE_CACHE_ENTRIES:
            _score_cache.popitem(last=False)
    return probability, explanations


def instruction_risk(text: str, model=None):
    production_model = model is None
    model = load_model() if model is None else model
    if model is None:
        return {'available':False,'blocked':False,'score':0.0,'features':[], 'complete':False,
                'degraded_reason':'optional_model_unavailable'}
    best = (0.0,[])
    complete = len(text) <= MAX_TEXT_CHARS
    scanned = 0
    for window in windows(text[:MAX_TEXT_CHARS], clauses=True):
        if scanned >= MAX_SEGMENTS:
            complete = False
            break
        scanned += 1
        result = _production_window_score(window, model) if production_model else score_window(window,model)
        if result[0] > best[0]:
            best = result
    return {'available':True,'blocked':best[0]>=model['threshold'],'score':best[0],
            'threshold':model['threshold'],'features':best[1], 'model_version':model['version'],
            'complete':complete, 'scanned_segments':scanned,
            'degraded_reason':None if complete else 'scan_budget_exhausted'}
