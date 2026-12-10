from sklearn.base import BaseEstimator,TransformerMixin
from .ml_features import extract_fraud_features
from .rule_checks import inspect_patterns
from .contextual_risk import inspect_contextual_risks
class RuleFeatures(BaseEstimator,TransformerMixin):
 def fit(self,X,y=None):return self
 def transform(self,X):
  result=[]
  for text in X:
   d=extract_fraud_features('',text)
   for prefix,findings in [('runtime',inspect_patterns('',text)),('context',inspect_contextual_risks('',text,''))]:
    d[prefix+'_count']=len(findings)
    for f in findings:d[prefix+'_'+str(f.get('code','UNKNOWN'))]=1
   result.append(d)
  return result
