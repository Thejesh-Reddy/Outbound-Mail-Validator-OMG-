"""Incremental text model; evaluate by scenario group before full-data refit."""
import argparse, csv, hashlib, json, logging, time
from pathlib import Path
from datetime import datetime, timezone
import joblib
import numpy as np
import sklearn
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from Content.intent_features import IntentFeatures
from sklearn.metrics import classification_report, confusion_matrix
from Content.preprocessing import email_to_text
ROOT = Path(__file__).resolve().parent
LABELS = ['SAFE', 'WARNING', 'RESTRICTED']

def save(obj, path):
    import os
    import time
    import uuid

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    tmp = path.with_name(
        f"{path.name}.{uuid.uuid4().hex}.tmp"
    )

    max_retries = 15

    try:
        joblib.dump(obj, tmp, compress=0)

        for attempt in range(max_retries):
            try:
                os.replace(tmp, path)
                return

            except PermissionError:
                if attempt == max_retries - 1:
                    raise

                delay = min(0.5 * (attempt + 1), 5)

                print(
                    f"Checkpoint file locked. "
                    f"Retry {attempt + 1}/{max_retries} "
                    f"in {delay} seconds...",
                    flush=True
                )

                time.sleep(delay)

    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    

def build():
    return Pipeline([('features', FeatureUnion([
        ('word', HashingVectorizer(n_features=2**18, ngram_range=(1,2), alternate_sign=False)),
        ('intent', IntentFeatures()),
        ('char', HashingVectorizer(n_features=2**18, analyzer='char', ngram_range=(3,5), alternate_sign=False))])),
        ('classifier', SGDClassifier(loss='log_loss', random_state=42, average=True, alpha=0.0005))])

def load(paths, limit):
    rows, seen = [], {}
    count = 0
    for path in paths:
        with path.open(encoding='utf-8-sig', newline='') as f:
            reader = csv.DictReader(f)
            if not {'subject','email body','expected verdict','scenario_group'} <= set(reader.fieldnames or []):
                raise ValueError(f'Invalid header: {path}')
            for r in reader:
                count += 1
                text = email_to_text(r['subject'], r['email body'])
                label = r['expected verdict'].strip().upper()
                group = (r.get('template_family') or r['scenario_group']).strip()
                # Original synthetic corpus uses language_category groups.
                if not r.get('template_family') and '_' in group:
                    group = group.split('_', 1)[1]
                if not text or label not in LABELS or not group: raise ValueError(f'Invalid row {count}')
                if text in seen and seen[text] != label: raise ValueError(f'Conflicting label at row {count}')
                if text not in seen:
                    seen[text] = label
                    rows.append((r['subject'],text,label,group,r['email body'],r.get('s.no',str(count))))
                if limit and count >= limit: return rows
    return rows

def main():
    p=argparse.ArgumentParser(); p.add_argument('--input',type=Path,default=ROOT/'data/training_emails.csv'); p.add_argument('--supplement',type=Path,action='append',default=[],help='Additional CSV file or directory to combine with --input; may be supplied more than once.'); p.add_argument('--limit',type=int,default=0); p.add_argument('--batch-size',type=int,default=1000); p.add_argument('--epochs',type=int,default=5); p.add_argument('--resume',action='store_true'); p.add_argument('--output',type=Path,default=ROOT/'models/email_classifier_candidate.joblib'); p.add_argument('--base-model',type=Path,default=ROOT/'models/email_classifier.joblib'); a=p.parse_args()
    if a.batch_size<1 or a.epochs<1 or a.limit<0: p.error('Invalid batch size, epochs or limit')
    paths = sorted(a.input.glob('*.csv')) if a.input.is_dir() else [a.input]
    for supplement in a.supplement:
        if supplement.is_dir():
            paths.extend(sorted(supplement.glob('*.csv')))
        else:
            paths.append(supplement)
    missing_files = [path for path in paths if not path.is_file()]
    if missing_files:
        raise FileNotFoundError(f'Training input file not found: {missing_files[0]}')
    paths = list(dict.fromkeys(path.resolve() for path in paths))
    rows=load(paths,a.limit); X=[r[1] for r in rows]; y=np.array([r[2] for r in rows]); g=[r[3] for r in rows]
    if not rows: raise ValueError('No valid training records')
    present_labels = set(y)
    required_labels = set(LABELS)

    if present_labels != required_labels:
        missing = required_labels - present_labels

        raise ValueError(
            "Three-class training requires SAFE, "
            "WARNING and RESTRICTED records. "
            f"Missing classes: {sorted(missing)}. "
            "Combine the failed-case data with the main corpus using "
            "--supplement Content/data/training_emails.csv."
        )

    print("Training class distribution:", flush=True)

    for label in LABELS:
        count = int(np.sum(y == label))
        print(f"{label}: {count}", flush=True)
    if len(set(g)) < 5:
        raise ValueError(
            "At least five independent scenario groups "
            "are required for grouped evaluation."
        )

    splits = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42
    ).split(X, y, g)

    valid_split = next(
        (
            (train_idx, test_idx)
            for train_idx, test_idx in splits
            if set(y[train_idx]) == set(LABELS)
            and set(y[test_idx]) == set(LABELS)
        ),
        None
    )

    if valid_split is None:
        raise ValueError(
            "Unable to create a grouped split containing "
            "all three classes. Expand scenario coverage."
        )

    tr, te = valid_split
    out=a.output; out.parent.mkdir(parents=True,exist_ok=True); ck=out.with_suffix('.checkpoint.joblib')
    h=hashlib.sha256()
    for r in rows: h.update(json.dumps(r,ensure_ascii=False).encode())
    signature = (
        h.hexdigest(),
        a.batch_size,
        a.epochs,
        sklearn.__version__,
       "v8-family-grouped"
    )
    state=joblib.load(ck) if a.resume else None
    if a.resume and state['signature']!=signature: raise ValueError('Checkpoint dataset/settings mismatch')
    def train(stage,indices):
        nonlocal state
        if state and state['stage']==stage: model=state['model']; start=state['step']
        else: model=build(); start=0
        batches=(len(indices)+a.batch_size-1)//a.batch_size
        for epoch in range(a.epochs):
            order=np.random.default_rng(42+epoch).permutation(indices)
            for b in range(batches):
                step=epoch*batches+b
                if step<start: continue
                ix=order[b*a.batch_size:(b+1)*a.batch_size]
                features=model['features'].transform([X[i] for i in ix])
                weights = np.array([1.5 if label == 'RESTRICTED' else 1.0 for label in y[ix]])
                model['classifier'].partial_fit(features,y[ix],classes=LABELS,sample_weight=weights)
                state={'signature':signature,'stage':stage,'step':step+1,'model':model}
                save(state,ck)
                print(f'{stage}: epoch {epoch+1}/{a.epochs}, batch {b+1}/{batches}',flush=True)
        return model
    def report(model,indices,name):
        predictions=[]
        with out.with_name(name+'.csv').open('w',encoding='utf-8-sig',newline='') as f:
            w = csv.writer(f)

            w.writerow([
                    's.no',
                    'subject',
                    'email body',
                    'expected verdict',
                    'ML prediction',
                    'ML confidence',
                    'SAFE probability',
                    'WARNING probability',
                    'RESTRICTED probability',
                    'test status',
                    'scenario_group'
                ])
            for start in range(0,len(indices),a.batch_size):
                ix=indices[start:start+a.batch_size]; proba=model.predict_proba([X[i] for i in ix]); classes=model.classes_; pred=classes[proba.argmax(axis=1)]; predictions.extend(pred)
                for i,v,prob in zip(ix,pred,proba):
                    scores=dict(zip(classes,prob)); w.writerow([rows[i][5],rows[i][0],rows[i][4],y[i],v,max(prob),scores['SAFE'],scores['WARNING'],scores['RESTRICTED'],'PASS' if y[i]==v else 'FAIL',g[i]])
        return {'metrics':classification_report(y[indices],predictions,labels=LABELS,output_dict=True,zero_division=0),'confusion_matrix':confusion_matrix(y[indices],predictions,labels=LABELS).tolist()}
    metrics_path=out.with_suffix('.json')
    if state and state['stage']=='refit': metrics=json.loads(metrics_path.read_text())
    else:
        known_tr,known_te=train_test_split(np.arange(len(rows)),test_size=0.2,random_state=42,stratify=y)
        known_path=out.with_name('known_scenario_metrics.json')
        if state and state['stage']=='evaluation':
            known_metrics=json.loads(known_path.read_text())
        else:
            known_model=train('known_scenarios',known_tr)
            known_metrics=report(known_model,known_te,'known_scenario_predictions')
            known_path.write_text(json.dumps(known_metrics,indent=2))
        model=train('evaluation',tr); metrics={'known_scenarios':known_metrics,'holdout':report(model,te,'testing_predictions'),'training_split':report(model,tr,'training_predictions'),'labels':LABELS,'status':'candidate_not_production_approved'}; metrics_path.write_text(json.dumps(metrics,indent=2))
    model=train('refit',np.arange(len(rows))); model.omg_model_version='incremental-v8-three-class-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'); metrics['full_training']=report(model,np.arange(len(rows)),'full_training_predictions'); metrics['model_version']=model.omg_model_version
    with out.with_name('testing_predictions.csv').open(encoding='utf-8-sig',newline='') as src, out.with_name('misclassified_emails.csv').open('w',encoding='utf-8-sig',newline='') as dst:
        reader=csv.DictReader(src); writer=csv.DictWriter(dst,fieldnames=reader.fieldnames); writer.writeheader(); writer.writerows(r for r in reader if r['test status']=='FAIL')
    save(model,out); metrics_path.write_text(json.dumps(metrics,indent=2)); ck.unlink(missing_ok=True); print(json.dumps(metrics,indent=2))
if __name__=='__main__': main()
