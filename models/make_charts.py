"""
Run this in your notebook/environment where your trained models and test data exist.
It makes 3 gallery images (1280x769) from YOUR real results. Nothing here is invented.

Usage (in your notebook):
    from make_charts import confusion_chart, comparison_chart, importance_chart

    confusion_chart(y_test, rf.predict(X_test), class_names)           # class_names = label_encoder.classes_
    comparison_chart({"Random Forest": rf, "Model 2": m2, "Model 3": m3, "Model 4": m4},
                     X_test, y_test)
    importance_chart(rf, feature_names)                                 # feature_names from model_meta.json
"""
import numpy as np
import matplotlib
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix, accuracy_score, precision_recall_fscore_support

BG, CARD, ACCENT, TEXT, MUTED = "#0f172a", "#1e293b", "#22c55e", "#f8fafc", "#94a3b8"


def _fig():
    fig = plt.figure(figsize=(12.8, 7.69), dpi=100)
    fig.patch.set_facecolor(BG)
    return fig


def _style(ax):
    ax.set_facecolor(CARD)
    ax.tick_params(colors=TEXT)
    for s in ax.spines.values():
        s.set_color(MUTED)


def confusion_chart(y_true, y_pred, class_names, out="3_confusion_matrix.png"):
    cm = confusion_matrix(y_true, y_pred)
    cmn = cm / cm.sum(axis=1, keepdims=True).clip(min=1)  # row-normalised
    fig = _fig()
    ax = fig.add_axes([0.20, 0.22, 0.72, 0.62])
    _style(ax)
    ax.imshow(cmn, cmap="Greens", vmin=0, vmax=1)
    ax.set_xticks(range(len(class_names)))
    ax.set_yticks(range(len(class_names)))
    ax.set_xticklabels(class_names, rotation=60, ha="right", fontsize=9, color=TEXT)
    ax.set_yticklabels(class_names, fontsize=9, color=TEXT)
    ax.set_xlabel("Predicted", color=TEXT, fontsize=13)
    ax.set_ylabel("Actual", color=TEXT, fontsize=13)
    fig.text(0.04, 0.93, "Confusion Matrix (test set, row-normalised)", color=TEXT,
             fontsize=24, fontweight="bold", va="center")
    fig.text(0.04, 0.88, "Network intrusion detection | CICIDS2017 | Random Forest",
             color=MUTED, fontsize=14, va="center")
    acc = accuracy_score(y_true, y_pred)
    fig.text(0.04, 0.05, f"Test accuracy: {acc:.4f}", color=ACCENT, fontsize=16, fontweight="bold")
    fig.savefig(out, facecolor=BG)
    plt.close(fig)


def comparison_chart(models, X_test, y_test, out="4_model_comparison.png"):
    names, accs, precs, recs, f1s = [], [], [], [], []
    for name, m in models.items():
        pred = m.predict(X_test)
        p, r, f, _ = precision_recall_fscore_support(y_test, pred, average="weighted", zero_division=0)
        names.append(name)
        accs.append(accuracy_score(y_test, pred))
        precs.append(p); recs.append(r); f1s.append(f)
    fig = _fig()
    ax = fig.add_axes([0.07, 0.17, 0.88, 0.60])
    _style(ax)
    x = np.arange(len(names)); w = 0.2
    for i, (lab, vals, col) in enumerate([("Accuracy", accs, "#22c55e"), ("Precision", precs, "#38bdf8"),
                                          ("Recall", recs, "#f59e0b"), ("F1", f1s, "#a78bfa")]):
        ax.bar(x + (i - 1.5) * w, vals, w, label=lab, color=col)
    ax.set_xticks(x); ax.set_xticklabels(names, fontsize=13, color=TEXT)
    lo = max(0.0, min(accs + precs + recs + f1s) - 0.05)
    ax.set_ylim(lo, 1.0)
    ax.legend(facecolor=CARD, labelcolor=TEXT, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.12))
    fig.text(0.04, 0.93, "Model Comparison", color=TEXT, fontsize=26, fontweight="bold", va="center")
    fig.text(0.04, 0.88, "Same test set | weighted precision, recall and F1", color=MUTED, fontsize=14, va="center")
    fig.text(0.04, 0.05, f"Note: y-axis starts at {lo:.2f}", color=MUTED, fontsize=12)
    fig.savefig(out, facecolor=BG)
    plt.close(fig)


def importance_chart(rf, feature_names, top=10, out="5_feature_importance.png"):
    imp = np.asarray(rf.feature_importances_)
    idx = np.argsort(imp)[::-1][:top][::-1]
    fig = _fig()
    ax = fig.add_axes([0.28, 0.12, 0.66, 0.68])
    _style(ax)
    ax.barh([feature_names[i] for i in idx], imp[idx], color=ACCENT)
    ax.tick_params(axis="y", labelsize=13)
    fig.text(0.04, 0.93, "Top 10 Most Important Features", color=TEXT, fontsize=26, fontweight="bold", va="center")
    fig.text(0.04, 0.88, "Random Forest feature importance | CICIDS2017", color=MUTED, fontsize=14, va="center")
    fig.savefig(out, facecolor=BG)
    plt.close(fig)
