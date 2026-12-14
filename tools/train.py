"""Воспроизводимый эксперимент. В сборку попадают только модель и метрики."""

import os

os.environ["OMP_NUM_THREADS"] = "2"
import datetime
import json
import re
import string

import numpy as np
from skl2onnx import to_onnx
from skl2onnx.common.data_types import FloatTensorType
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from wordfreq import top_n_list
from zxcvbn import zxcvbn
from zxcvbn.frequency_lists import FREQUENCY_LISTS

from pg.analysis import DATA, NAMES, RU, features, hit

SEED = 721


def corpus():
    """Общедоступные примеры zxcvbn и синтетические строки для разных классов."""
    rng = np.random.default_rng(SEED)
    common = FREQUENCY_LISTS["passwords"]
    words = []
    for lang, pattern in (("ru", "[а-яё]{4,10}"), ("en", "[a-z]{4,10}")):
        subset = [w for w in top_n_list(lang, 40000) if re.fullmatch(pattern, w)][:7776]
        assert len(set(subset)) == 7776
        (DATA / (lang + ".txt")).write_text("\n".join(subset), encoding="utf8")
        words.extend(subset)
    out = dict.fromkeys(common[:6500])

    def pick(s):
        return s[int(rng.integers(len(s)))]

    for i in range(18500):
        if i % 5 == 0:
            s = pick(common).capitalize() + str(rng.integers(10, 10000)) + pick("!@#")
        elif i % 5 == 1:
            s = pick("-_.").join(pick(words) for _ in range(int(rng.integers(2, 6))))
        elif i % 5 == 2:
            s = pick(words) + str(rng.integers(10, 100000))
        else:
            chars = pick(
                [
                    string.ascii_lowercase,
                    string.digits,
                    RU,
                    string.ascii_letters + string.digits + "!@$#%",
                ]
            )
            s = "".join(pick(chars) for _ in range(int(rng.integers(5, 24))))
        out[s] = None
    for i in range(2200):
        s = "".join(
            pick(string.ascii_lowercase + string.digits)
            for _ in range(int(rng.integers(2, 7)))
        )
        out[s if i % 4 else s * 2] = None
    return list(out)


def metrics(y, p):
    prec, rec, f1, _ = precision_recall_fscore_support(
        y, p, average="weighted", zero_division=0
    )
    return dict(
        accuracy=accuracy_score(y, p),
        precision=prec,
        recall=rec,
        f1=f1,
        confusion=confusion_matrix(y, p, labels=range(5)).tolist(),
    )


def train():
    rows = corpus()
    bloom = (DATA / "bloom.bin").read_bytes()
    labels = []
    for p in rows:
        base = zxcvbn(p)["score"]
        labels.append(min(1, base) if hit(bloom, p) else base)
    x = np.array([features(p) for p in rows], dtype=np.float32)
    y = np.array(labels, dtype=np.int64)
    train, hold = train_test_split(
        np.arange(len(y)), test_size=0.3, random_state=SEED, stratify=y
    )
    val, test = train_test_split(hold, test_size=0.5, random_state=SEED, stratify=y[hold])
    info = dict(
        version="1.1",
        date=str(datetime.date.today()),
        data="zxcvbn 4.5.0 + wordfreq 3.1.1 + synthetic v2 + HIBP Tiny",
        seed=SEED,
        features=NAMES,
        split=list(map(len, [train, val, test])),
        baseline=np.median(x[train], axis=0).tolist(),
        validation={},
    )
    best = None
    for leaves in [9, 25]:
        model = HistGradientBoostingClassifier(
            max_leaf_nodes=leaves, max_iter=90, random_state=SEED, early_stopping=False
        )
        model.fit(x[train], y[train])
        m = metrics(y[val], model.predict(x[val]))
        info["validation"][leaves] = m
        if not best or best[0] < m["f1"]:
            best = (m["f1"], leaves, model)
    _, info["leaves"], model = best
    info["test"] = metrics(y[test], model.predict(x[test]))
    obj = to_onnx(
        model,
        initial_types=[("features", FloatTensorType([None, x.shape[1]]))],
        options={id(model): {"zipmap": False}},
        target_opset=17,
    )
    (DATA / "model.onnx").write_bytes(obj.SerializeToString())
    (DATA / "model.json").write_text(
        json.dumps(info, ensure_ascii=False, indent=2), encoding="utf8"
    )
    print(info["split"], info["test"], flush=True)
    from pg.analysis import Analyzer

    a = Analyzer()
    scores = [a.score(rows[i], explain=False) for i in test]
    results = {
        name: metrics(y[test], [getter(s) for s in scores])
        for name, getter in [
            ("onnx", lambda s: s.ml),
            ("dictionary", lambda s: s.dictionary),
            ("combined", lambda s: s.level),
            ("entropy", lambda s: sum(s.bits >= b for b in (20, 35, 55, 75))),
        ]
    }
    results["breach_count"] = sum(s.breach for s in scores)
    results["breach_strong"] = sum(s.breach and s.level >= 3 for s in scores)
    (DATA.parent / "reports/comparison.json").write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    train()
